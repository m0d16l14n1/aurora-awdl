// SPDX-License-Identifier: GPL-2.0-only
//! The Wayland clipboard for a program without a window.
//!
//! A normal Wayland client may read and set the clipboard only while its window has the keyboard focus. The
//! data-control protocol (ext_data_control_v1, and zwlr_data_control_v1 before it) is the one for clipboard
//! managers: it says when the clipboard changes, so nothing has to poll, and it lets us offer content that
//! is made only when somebody pastes it. The two have the same requests and events, in the same order, and
//! this is all that is needed of the wire format.
//!
//! ```no_run
//! # use awdl::clip::{Board, Clipboard, data::text_content};
//! let clipboard = Clipboard::new(|selection| println!("copied: {:?}", selection.mimes), || println!("the desktop is gone"));
//! clipboard.start()?; // and again after it was lost
//! clipboard.offer(text_content("to paste"))?;
//! # Ok::<(), awdl::Error>(())
//! ```

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use super::copy::{Content, Data};
use super::data::{SECRET_MIME, TEXT_MIMES};
use super::{fd, now};
use crate::util::{Lock, token_hex};
use crate::{Error, Result, sock};

const MANAGERS: [&str; 2] = ["ext_data_control_manager_v1", "zwlr_data_control_manager_v1"];
/// On everything we put on the clipboard, so that we know it again when the compositor reports it
pub(super) const OWN_MIME: &str = "application/x-aurora-clip;id=";
/// Of one offer; a program that offers more is broken
const MAX_MIMES: usize = 64;
/// Longer than that they do not fit into a message
const MAX_MIME: usize = 1024;
const ANSWER: Duration = Duration::from_secs(5);
/// The longest silence of a program whose clipboard we read
pub const SILENCE: Duration = Duration::from_secs(10);
/// How long the program that pastes may stop reading
const STALL: Duration = Duration::from_secs(30);

/// What is on the clipboard: the types it can be had in. An empty one: nothing.
#[derive(Clone, Debug, Default)]
pub struct Selection {
    pub mimes: Vec<String>,
    /// When we heard of it, on the clock of `clip::now`
    pub at: f64,
    serial: u64,
}

impl Selection {
    pub fn has(&self, mime: &str) -> bool {
        self.mimes.iter().any(|m| m == mime)
    }

    /// The first of the wanted types that is there
    pub fn pick<'a>(&self, wanted: &[&'a str]) -> Option<&'a str> {
        wanted.iter().find(|m| self.has(m)).copied()
    }

    /// Set if one of our own programs put it there: what `offer` gave
    pub fn token(&self) -> Option<&str> {
        self.mimes.iter().find_map(|m| m.strip_prefix(OWN_MIME))
    }

    #[cfg(test)]
    pub fn test(serial: u64, mimes: Vec<String>) -> Selection {
        Selection { mimes, at: now(), serial }
    }
}

/// A clipboard that can be read and set
pub trait Board: Send + Sync {
    /// What is there now; empty also without a desktop
    fn selection(&self) -> Selection;

    /// The content in one of its types. None if something else was copied since, the program that owns it is
    /// silent for this time, or there are more than `limit` bytes.
    fn read(&self, selection: &Selection, mime: &str, limit: usize, silence: Duration) -> Option<Vec<u8>>;

    /// Put this there. The answer is the token its selection will carry.
    fn offer(&self, content: Content) -> Result<String>;

    fn read_text(&self, selection: &Selection, limit: usize) -> Option<String> {
        let raw = self.read(selection, selection.pick(&TEXT_MIMES)?, limit, SILENCE)?;
        Some(String::from_utf8(raw).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }

    /// A password manager put it there. One that does not say is taken for one.
    fn is_secret(&self, selection: &Selection) -> bool {
        selection.has(SECRET_MIME)
            && self.read(selection, SECRET_MIME, 64, Duration::from_secs(2)).is_none_or(|s| matches!(s.trim_ascii(), b"secret" | b""))
    }
}

pub fn socket_path() -> PathBuf {
    let set = |name| std::env::var_os(name).filter(|v| !v.is_empty());
    let run = set("XDG_RUNTIME_DIR").unwrap_or_else(|| format!("/run/user/{}", unsafe { libc::getuid() }).into());
    // An absolute name stands for itself
    Path::new(&run).join(set("WAYLAND_DISPLAY").unwrap_or_else(|| "wayland-0".into()))
}

// --------------------------------------------------------------------------------------------- the protocol

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Registry,
    Callback,
    /// A seat or the manager: nothing comes from them that we need
    Quiet,
    Device,
    Offer,
    Source,
}

#[derive(Default)]
struct State {
    kinds: HashMap<u32, Kind>,
    free: Vec<u32>,
    last: u32,
    globals: HashMap<String, u32>,
    /// What programs offer, by the compositor's number for it
    offers: HashMap<u32, Vec<String>>,
    /// What we offer
    sources: HashMap<u32, Arc<Content>>,
    manager: u32,
    device: u32,
    current: u32,
    selection: Selection,
    primary: u32,
    /// Questions the compositor has answered
    answers: u32,
    over: bool,
}

/// What is to be reported
#[derive(Default)]
struct News {
    selection: Option<Selection>,
    over: bool,
}

/// One connection to the compositor
struct Line {
    sock: UnixStream,
    state: Mutex<State>,
    answered: Condvar,
    news: Mutex<News>,
    told: Condvar,
}

/// The arguments of one event
struct Args<'a>(&'a [u8]);

fn unreadable() -> Error {
    Error::bad("unreadable message")
}

impl<'a> Args<'a> {
    fn number(&mut self) -> Result<u32> {
        let (first, rest) = self.0.split_first_chunk().ok_or_else(unreadable)?;
        self.0 = rest;
        Ok(u32::from_ne_bytes(*first))
    }

    fn text(&mut self) -> Result<String> {
        let size = self.number()? as usize;
        let text = self.0.get(..size).ok_or_else(unreadable)?;
        self.0 = self.0.get(size.next_multiple_of(4)..).unwrap_or_default();
        Ok(String::from_utf8_lossy(text.strip_suffix(b"\0").unwrap_or(text)).into_owned())
    }
}

/// The arguments of one request
#[derive(Default)]
struct Request(Vec<u8>);

impl Request {
    fn number(mut self, n: u32) -> Self {
        self.0.extend(n.to_ne_bytes());
        self
    }

    fn text(mut self, text: &str) -> Self {
        self = self.number(text.len() as u32 + 1);
        self.0.extend(text.bytes());
        self.0.resize((self.0.len() + 1).next_multiple_of(4), 0);
        self
    }
}

const DISPLAY: u32 = 1;

impl State {
    fn add(&mut self, kind: Kind) -> u32 {
        let id = self.free.pop().unwrap_or_else(|| {
            self.last += 1;
            self.last
        });
        self.kinds.insert(id, kind);
        id
    }
}

impl Line {
    fn send(&self, id: u32, request: u32, args: Request, with: Option<BorrowedFd>) -> Result<()> {
        let mut message = Vec::with_capacity(8 + args.0.len());
        message.extend(id.to_ne_bytes());
        message.extend(((8 + args.0.len() as u32) << 16 | request).to_ne_bytes());
        message.extend(args.0);
        fd::send(&self.sock, &message, with).map_err(|e| {
            // A part of it may be on its way: nothing that follows would be understood
            let _ = self.sock.shutdown(Shutdown::Both);
            Error::bad(format!("the desktop does not answer: {e}"))
        })
    }

    /// Until the compositor has handled all that was sent before
    fn roundtrip(&self) -> Result<()> {
        let mut state = self.state.hold();
        let wanted = state.answers + 1;
        let id = state.add(Kind::Callback);
        self.send(DISPLAY, 0, Request::default().number(id), None)?;
        let waiting = |s: &mut State| s.answers < wanted && !s.over;
        let state = self.answered.wait_timeout_while(state, ANSWER, waiting).unwrap_or_else(PoisonError::into_inner).0;
        if state.answers < wanted { Err(Error::bad("The desktop does not answer")) } else { Ok(()) }
    }

    fn bind(&self, state: &mut State, registry: u32, name: &str) -> Result<u32> {
        let number = state.globals.get(name).copied()
            .ok_or_else(|| Error::bad("This desktop does not let background programs use the clipboard"))?;
        let id = state.add(Kind::Quiet);
        self.send(registry, 0, Request::default().number(number).text(name).number(1).number(id), None)?;
        Ok(id)
    }

    fn set_up(&self) -> Result<()> {
        let registry = {
            let mut state = self.state.hold();
            let registry = state.add(Kind::Registry);
            self.send(DISPLAY, 1, Request::default().number(registry), None)?;
            registry
        };
        self.roundtrip()?;
        {
            let state = &mut *self.state.hold();
            let manager = MANAGERS.into_iter().find(|m| state.globals.contains_key(*m)).unwrap_or(MANAGERS[0]);
            state.manager = self.bind(state, registry, manager)?;
            let seat = self.bind(state, registry, "wl_seat")?;
            state.device = state.add(Kind::Device);
            self.send(state.manager, 1, Request::default().number(state.device).number(seat), None)?;
        }
        self.roundtrip()
    }

    fn end(&self) {
        let _ = self.sock.shutdown(Shutdown::Both);
        {
            let mut state = self.state.hold();
            state.over = true;
            state.sources.clear();
            state.offers.clear();
            state.selection = Selection::default();
        }
        self.answered.notify_all();
        self.news.hold().over = true;
        self.told.notify_all();
    }

    /// Everything the compositor says, until the connection is over
    fn listen(&self, serials: &AtomicU64) -> Result<()> {
        let (mut buf, mut held, mut fds) = (vec![0; 64 << 10], Vec::new(), VecDeque::new());
        loop {
            let n = fd::receive(&self.sock, &mut buf, &mut fds)?;
            if n == 0 {
                return Err(Error::bad("closed"));
            }
            held.extend_from_slice(&buf[..n]);
            let mut at = 0;
            while let Some((head, rest)) = held[at..].split_first_chunk::<8>() {
                let [id, word] = [&head[..4], &head[4..]].map(|n| u32::from_ne_bytes(n.try_into().unwrap_or_default()));
                let size = (word >> 16) as usize;
                let args = size.checked_sub(8).ok_or_else(unreadable)?;
                let Some(args) = rest.get(..args) else { break };
                self.event(id, word & 0xffff, Args(args), &mut fds, serials)?;
                at += size;
            }
            held.drain(..at);
        }
    }

    fn event(&self, id: u32, event: u32, mut args: Args, fds: &mut VecDeque<OwnedFd>, serials: &AtomicU64) -> Result<()> {
        let state = &mut *self.state.hold();
        if id == DISPLAY {
            if event == 0 {
                let (_object, code, text) = (args.number()?, args.number()?, args.text()?);
                return Err(Error::bad(format!("{text} ({code})")));
            }
            let gone = args.number()?;
            if state.kinds.remove(&gone).is_some() {
                state.free.push(gone);
            }
            return Ok(());
        }
        match (state.kinds.get(&id), event) {
            (Some(Kind::Registry), 0) => {
                let (number, name) = (args.number()?, args.text()?);
                state.globals.entry(name).or_insert(number);
            }
            (Some(Kind::Callback), _) => {
                state.answers += 1;
                self.answered.notify_all();
            }
            (Some(Kind::Device), 0) => {
                let offer = args.number()?;
                state.kinds.insert(offer, Kind::Offer);
                state.offers.insert(offer, Vec::new());
            }
            (Some(Kind::Device), 1) => {
                let before = std::mem::replace(&mut state.current, args.number()?);
                let mimes = state.offers.get(&state.current).cloned().unwrap_or_default();
                state.selection = Selection { mimes, at: now(), serial: serials.fetch_add(1, Ordering::Relaxed) + 1 };
                self.let_go(state, before)?;
                // What was there when we came was not copied just now: it is no news
                if state.answers >= 2 {
                    self.news.hold().selection = Some(state.selection.clone());
                    self.told.notify_all();
                }
            }
            (Some(Kind::Device), 2) => return Err(Error::bad("the seat was removed")),
            (Some(Kind::Device), 3) => {
                // What is marked with the mouse is not for us
                let before = std::mem::replace(&mut state.primary, args.number()?);
                self.let_go(state, before)?;
            }
            (Some(Kind::Offer), 0) => {
                let mime = args.text()?;
                if let Some(offer) = state.offers.get_mut(&id).filter(|o| o.len() < MAX_MIMES) {
                    offer.push(mime);
                }
            }
            (Some(Kind::Source), 0) => {
                let (mime, to) = (args.text()?, fds.pop_front().ok_or_else(|| Error::bad("a paste without its pipe"))?);
                if let Some(data) = state.sources.get(&id).and_then(|s| s.get(&mime)).cloned() {
                    thread::Builder::new().name("clip-paste".into()).spawn(move || paste(to, &data, &mime))?;
                }
            }
            (Some(Kind::Source), 1) => {
                // Something else was copied. KWin says it twice, but it can be let go only once; its number is
                // free when the compositor says so
                if state.sources.remove(&id).is_some() {
                    self.send(id, 1, Request::default(), None)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn let_go(&self, state: &mut State, offer: u32) -> Result<()> {
        if ![0, state.current, state.primary].contains(&offer) && state.offers.remove(&offer).is_some() {
            state.kinds.remove(&offer);
            self.send(offer, 1, Request::default(), None)?;
        }
        Ok(())
    }

    /// The next change; of those that came meanwhile only the last one. None at the end.
    fn next(&self) -> Option<Selection> {
        let idle = |news: &mut News| news.selection.is_none() && !news.over;
        let mut news = self.told.wait_while(self.news.hold(), idle).unwrap_or_else(PoisonError::into_inner);
        if news.over { None } else { news.selection.take() }
    }

    fn read(&self, selection: &Selection, mime: &str, limit: usize, silence: Duration) -> Result<Vec<u8>> {
        let (mut from, to) = io::pipe()?;
        {
            let state = self.state.hold();
            if state.selection.serial != selection.serial || !state.selection.has(mime) {
                return Err(Error::bad("something else was copied since"));
            }
            self.send(state.current, 0, Request::default().text(mime), Some(to.as_fd()))?;
        }
        drop(to);
        let (mut out, mut buf) = (Vec::new(), vec![0; 64 << 10]);
        loop {
            if !sock::readable(&from, Some(silence), &|| false)? {
                return Err(Error::bad("its owner does not send it"));
            }
            match from.read(&mut buf) {
                Ok(0) => return Ok(out),
                Ok(n) if out.len() + n > limit => return Err(Error::bad("it is too large")),
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn offer(&self, content: Content) -> Result<String> {
        if content.is_empty() {
            return Err(Error::bad("there is nothing to put on the clipboard"));
        }
        let token = token_hex(8);
        let state = &mut *self.state.hold();
        if state.over {
            return Err(gone());
        }
        let source = state.add(Kind::Source);
        self.send(state.manager, 0, Request::default().number(source), None)?;
        let own = format!("{OWN_MIME}{token}");
        for mime in content.keys().filter(|m| m.len() <= MAX_MIME).chain([&own]) {
            self.send(source, 0, Request::default().text(mime), None)?;
        }
        state.sources.insert(source, Arc::new(content));
        self.send(state.device, 0, Request::default().number(source), None)?;
        Ok(token)
    }
}

/// Write what is pasted into the other program's pipe.
fn paste(to: OwnedFd, data: &Data, mime: &str) {
    let mut to = io::PipeWriter::from(to);
    let write = |to: &mut io::PipeWriter| -> io::Result<()> {
        let data = data.get()?;
        let mut left = &data[..];
        fd::nonblocking(to)?;
        while !left.is_empty() {
            if !sock::writable(to, STALL, &|| false)? {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "the other program stopped reading"));
            }
            match to.write(left) {
                Ok(n) => left = &left[n..],
                Err(e) if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    };
    match write(&mut to) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => log::warn!("Pasting {mime} failed: {e}"),
        _ => {}
    }
}

// -------------------------------------------------------------------------------------------- the clipboard

fn gone() -> Error {
    Error::bad("not connected to the desktop")
}

struct Ours {
    changed: Box<dyn Fn(&Selection) + Send + Sync>,
    lost: Box<dyn Fn() + Send + Sync>,
    line: Mutex<Option<Arc<Line>>>,
    /// One at a time: a second connection would tell everything twice
    starting: Mutex<()>,
    /// So that `start` notices a `stop` that came while it waited for the desktop
    stops: AtomicU64,
    /// Goes on over all connections, so that a selection of an earlier one is not taken for one of this
    serials: AtomicU64,
}

/// The clipboard of the desktop, over as many connections as it takes. When it is dropped it is stopped.
pub struct Clipboard(Arc<Ours>);

impl Clipboard {
    /// `changed` is told of each thing that is copied from now on, by us too (see `Selection::token`). It has
    /// a thread of its own, so it may read the content; what is copied meanwhile waits, and only the last of
    /// it is reported. `lost` is called when the connection breaks, not after `stop`.
    pub fn new(changed: impl Fn(&Selection) + Send + Sync + 'static, lost: impl Fn() + Send + Sync + 'static) -> Clipboard {
        Clipboard(Arc::new(Ours { changed: Box::new(changed), lost: Box::new(lost), line: Mutex::default(), starting: Mutex::default(), stops: AtomicU64::new(0), serials: AtomicU64::new(0) }))
    }

    /// Connect to the desktop of this session, if there is no connection. The error is for the user. It also
    /// fails if there is a `stop` before it is done.
    pub fn start(&self) -> Result<()> {
        self.start_at(&socket_path())
    }

    pub fn start_at(&self, path: &Path) -> Result<()> {
        let stops = self.0.stops.load(Ordering::Acquire);
        let _one = self.0.starting.hold();
        if self.connected() {
            return Ok(());
        }
        let sock = UnixStream::connect(path).map_err(|e| {
            log::debug!("{}: {e}", path.display());
            Error::bad("No Wayland desktop to share the clipboard of")
        })?;
        sock.set_write_timeout(Some(ANSWER))?;
        let state = Mutex::new(State { last: DISPLAY, ..State::default() });
        let line = Arc::new(Line { sock, state, answered: Condvar::new(), news: Mutex::default(), told: Condvar::new() });
        let (ours, on) = (self.0.clone(), line.clone());
        thread::Builder::new().name("clip-wayland".into()).spawn(move || {
            let why = on.listen(&ours.serials);
            on.end();
            let was_in_use = ours.line.hold().take_if(|line| Arc::ptr_eq(line, &on)).is_some();
            if let Err(why) = why && was_in_use {
                log::warn!("The connection to the clipboard broke: {why}");
                (ours.lost)();
            }
        })?;
        let (ours, on) = (self.0.clone(), line.clone());
        let ready = line.set_up().and_then(|()| Ok(thread::Builder::new().name("clip-change".into()).spawn(move || {
            while let Some(selection) = on.next() {
                // Whatever goes wrong with one, the next one is told again
                if catch_unwind(AssertUnwindSafe(|| (ours.changed)(&selection))).is_err() {
                    log::error!("handling what was copied failed");
                }
            }
        })?));
        if let Err(e) = ready {
            line.end();
            return Err(e);
        }
        {
            let mut now = self.0.line.hold();
            if self.0.stops.load(Ordering::Acquire) != stops {
                drop(now);
                line.end();
                return Err(gone());
            }
            *now = Some(line.clone());
        }
        if line.state.hold().over {
            self.0.line.hold().take_if(|l| Arc::ptr_eq(l, &line));
            return Err(gone());
        }
        Ok(())
    }

    /// Disconnect. What we had put on the clipboard is gone from it then.
    pub fn stop(&self) {
        let line = {
            let mut now = self.0.line.hold();
            self.0.stops.fetch_add(1, Ordering::Release);
            now.take()
        };
        if let Some(line) = line {
            line.end();
        }
    }

    pub fn connected(&self) -> bool {
        self.0.line.hold().is_some()
    }

    /// What is there now; empty also without a connection
    pub fn selection(&self) -> Selection {
        self.line().map(|line| line.state.hold().selection.clone()).unwrap_or_default()
    }

    fn line(&self) -> Option<Arc<Line>> {
        self.0.line.hold().clone()
    }
}

impl Board for Clipboard {
    fn selection(&self) -> Selection {
        Clipboard::selection(self)
    }

    fn read(&self, selection: &Selection, mime: &str, limit: usize, silence: Duration) -> Option<Vec<u8>> {
        self.line()?.read(selection, mime, limit, silence).inspect_err(|e| log::debug!("reading the {mime} on the clipboard: {e}")).ok()
    }

    fn offer(&self, content: Content) -> Result<String> {
        self.line().ok_or_else(gone)?.offer(content)
    }
}

impl Drop for Clipboard {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clip::copy::PNG;
    use crate::clip::wait_for;
    use crate::clip::data::{mark_secret, text_content};
    use crate::program::on_path;
    use crate::util::TempDir;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::AtomicU32;
    use std::time::Instant;

    /// A compositor of our own: the clipboard of the session the tests run in is not touched
    struct KWin {
        dir: TempDir,
        bus: Child,
    }

    impl KWin {
        fn start() -> Option<KWin> {
            on_path("kwin_wayland").and(on_path("dbus-run-session"))?;
            let dir = TempDir::new();
            let mut run = Command::new("dbus-run-session");
            run.args(["--", "kwin_wayland", "--virtual", "--no-lockscreen", "--socket", "clip-test"]).process_group(0)
                .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
                .env_remove("WAYLAND_DISPLAY").env_remove("DISPLAY").env_remove("DBUS_SESSION_BUS_ADDRESS")
                .env("KWIN_COMPOSE", "Q").env("HOME", dir.path());
            for (name, folder) in [("RUNTIME_DIR", ""), ("CONFIG_HOME", "config"), ("CACHE_HOME", "cache"), ("DATA_HOME", "data"), ("STATE_HOME", "state")] {
                run.env(format!("XDG_{name}"), dir.path().join(folder));
            }
            let kwin = KWin { bus: run.spawn().unwrap(), dir };
            let end = Instant::now() + Duration::from_secs(15);
            while !kwin.socket().exists() {
                if Instant::now() > end {
                    eprintln!("KWin does not start here: not tested");
                    return None;
                }
                thread::sleep(Duration::from_millis(50));
            }
            Some(kwin)
        }

        fn socket(&self) -> PathBuf {
            self.dir.path().join("clip-test")
        }

        fn client(&self, changed: impl Fn(&Selection) + Send + Sync + 'static) -> Clipboard {
            let c = Clipboard::new(changed, || {});
            c.start_at(&self.socket()).unwrap();
            c
        }
    }

    impl Drop for KWin {
        fn drop(&mut self) {
            // The whole group: the bus does not end what it ran
            for signal in [libc::SIGTERM, libc::SIGKILL] {
                unsafe { libc::kill(-(self.bus.id() as i32), signal) };
                thread::sleep(Duration::from_millis(300));
            }
            let _ = self.bus.wait();
        }
    }

    #[test]
    fn in_a_desktop() {
        let Some(kwin) = KWin::start() else { return };
        #[track_caller]
        fn is(c: &Clipboard, token: &str) {
            wait_for("offer", || c.selection().token() == Some(token));
        }
        let read = |c: &Clipboard, mime| c.read(&c.selection(), mime, 1 << 30, SILENCE);
        let text = |c: &Clipboard| c.read_text(&c.selection(), 1 << 20);

        let seen = Arc::new(Mutex::new(Vec::new()));
        let (a, told) = (kwin.client(|_| {}), seen.clone());
        let first = a.offer(text_content("copied an hour ago")).unwrap();
        is(&a, &first);
        let b = kwin.client(move |s| told.hold().push(s.token().map(str::to_string)));
        // It can be read, but it is not taken for something new
        assert_eq!(text(&b).unwrap(), "copied an hour ago");
        thread::sleep(Duration::from_millis(300));
        assert!(seen.hold().is_empty());

        // Both ways
        let token = a.offer(text_content("héllo 🚀")).unwrap();
        is(&b, &token);
        assert_eq!((text(&b).unwrap().as_str(), read(&b, PNG)), ("héllo 🚀", None));
        wait_for("report", || seen.hold().last() == Some(&Some(token.clone())));
        assert!(!b.is_secret(&b.selection()));
        let old = b.selection();
        let token = b.offer(text_content("reply")).unwrap();
        is(&a, &token);
        assert_eq!(text(&a).unwrap(), "reply");
        is(&b, &token);
        assert!(b.read_text(&old, 100).is_none(), "something else was copied since");
        assert!(b.offer(Content::new()).is_err());
        assert_eq!(text(&a).unwrap(), "reply", "an empty offer changes nothing");

        // Large, and made when it is asked for
        let (made, blob) = (Arc::new(AtomicU32::new(0)), Arc::new((0..30_000_000u32).map(|i| (i.wrapping_mul(i) >> 7) as u8).collect::<Vec<_>>()));
        let (count, data) = (made.clone(), blob.clone());
        let mut content = Content::from([(PNG.into(), Data::later(move || {
            count.fetch_add(1, Ordering::Relaxed);
            Ok(data.to_vec())
        })), ("x/fails".into(), Data::later(|| Err(io::ErrorKind::NotFound.into())))]);
        mark_secret(&mut content);
        is(&b, &a.offer(content).unwrap());
        thread::sleep(Duration::from_millis(200));
        assert_eq!(made.load(Ordering::Relaxed), 0);
        assert!(read(&b, PNG).unwrap() == *blob);
        assert!(b.read(&b.selection(), PNG, 1000, SILENCE).is_none());
        assert_eq!(read(&b, "x/fails").unwrap(), b"");
        assert!(b.is_secret(&b.selection()));

        // Many at once: the last one stays, and nothing is left over of the others
        let last = (0..300).map(|i| a.offer(text_content(&format!("n{i}"))).unwrap()).last().unwrap();
        is(&b, &last);
        assert_eq!(text(&b).unwrap(), "n299");
        wait_for("end of the old ones", || a.line().unwrap().state.hold().sources.len() == 1);
        assert!(b.line().unwrap().state.hold().offers.len() < 5);

        // Who goes takes along what it offered
        a.stop();
        assert!(!a.connected() && a.offer(text_content("x")).is_err() && a.selection().mimes.is_empty());
        wait_for("empty clipboard", || b.selection().mimes.is_empty());
        a.start_at(&kwin.socket()).unwrap();
        is(&b, &a.offer(text_content("again")).unwrap());

        let lost = Arc::new(AtomicU32::new(0));
        let count = lost.clone();
        let c = Clipboard::new(|_| {}, move || { count.fetch_add(1, Ordering::Relaxed); });
        c.start_at(&kwin.socket()).unwrap();
        drop(kwin);
        wait_for("end", || lost.load(Ordering::Relaxed) == 1 && !c.connected());
    }

    /// Just enough of a compositor to connect to: it answers the first `answers` questions at once, and after
    /// that one for each `more`. After the second it tells of something copied for each `copy`.
    fn desktop(path: &Path, answers: usize, more: std::sync::mpsc::Receiver<bool>) -> thread::JoinHandle<()> {
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let say = |id: u32, event: u32, args: Request| {
                let head = [id, (8 + args.0.len() as u32) << 16 | event].map(u32::to_ne_bytes).concat();
                let _ = (&sock).write_all(&[head, args.0].concat());
            };
            let (mut asked, mut device, mut offer) = (0, 0, 0xff00_0000);
            let mut head = [0; 8];
            while (&sock).read_exact(&mut head).is_ok() {
                let [id, word] = [&head[..4], &head[4..]].map(|n| u32::from_ne_bytes(n.try_into().unwrap()));
                let mut args = vec![0; (word >> 16) as usize - 8];
                (&sock).read_exact(&mut args).unwrap();
                let first = args.first_chunk().map_or(0, |n| u32::from_ne_bytes(*n));
                match (id, word & 0xffff) {
                    (DISPLAY, 1) => for (n, name) in [MANAGERS[0], "wl_seat"].iter().enumerate() {
                        say(first, 0, Request::default().number(n as u32 + 1).text(name).number(1));
                    },
                    (DISPLAY, _) => {
                        asked += 1;
                        if asked > answers && more.recv().is_err() {
                            return;
                        }
                        say(first, 0, Request::default().number(0));
                        say(DISPLAY, 1, Request::default().number(first));
                    }
                    // The manager gives us the device
                    (_, 1) if args.len() == 8 => device = first,
                    _ => {}
                }
                while asked == 2 && let Ok(true) = more.recv() {
                    offer += 1;
                    say(device, 0, Request::default().number(offer));
                    say(offer, 0, Request::default().text(&format!("x/{offer}")));
                    say(device, 1, Request::default().number(offer));
                }
            }
        })
    }

    #[test]
    fn stopped_while_it_starts() {
        let dir = TempDir::new();
        let path = dir.path().join("desktop");
        let (go, more) = std::sync::mpsc::channel();
        let far = desktop(&path, 1, more);
        let c = Clipboard::new(|_| {}, || panic!("it was us who stopped"));
        thread::scope(|scope| {
            let start = scope.spawn(|| c.start_at(&path));
            thread::sleep(Duration::from_millis(200));
            assert!(!start.is_finished());
            c.stop();
            go.send(true).unwrap();
            drop(go);
            assert!(start.join().unwrap().is_err());
        });
        assert!(!c.connected());
        far.join().unwrap();
    }

    #[test]
    fn a_change_that_makes_us_stumble() {
        let dir = TempDir::new();
        let path = dir.path().join("desktop");
        let (copy, more) = std::sync::mpsc::channel();
        let far = desktop(&path, 2, more);
        let seen = Arc::new(AtomicU32::new(0));
        let count = seen.clone();
        let c = Clipboard::new(move |_| assert!(count.fetch_add(1, Ordering::Relaxed) > 0, "as meant"), || {});
        // Two at once are one connection: the desktop here takes no other
        thread::scope(|scope| (0..2).for_each(|_| { scope.spawn(|| c.start_at(&path).unwrap()); }));
        for n in 1..=2 {
            copy.send(true).unwrap();
            wait_for("report", || seen.load(Ordering::Relaxed) == n);
        }
        drop(copy);
        c.stop();
        far.join().unwrap();
    }

    #[test]
    fn no_desktop() {
        let dir = TempDir::new();
        let c = Clipboard::new(|_| {}, || panic!("was never there"));
        assert!(c.start_at(&dir.path().join("none")).is_err());
        // One that says something unreadable, one that says nothing sensible, one that goes
        for said in [&b"\x01\0\0\0\0\0\x04\0"[..], b"\x02\0\0\0\0\0\x0c\0\xff\xff\xff\xff", b"\x01\0\0\0\0\0\x14\0\0\0\0\0\0\0\0\0\xff\xff\xff\x7f", b""] {
            let path = dir.path().join(token_hex(4));
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            let far = thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                sock.write_all(said).unwrap();
            });
            assert!(c.start_at(&path).is_err());
            assert!(!c.connected());
            far.join().unwrap();
        }
    }
}
