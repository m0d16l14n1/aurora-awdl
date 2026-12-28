// SPDX-License-Identifier: GPL-2.0-only
//! The clipboard shared both ways with devices that were paired: this side of it.
//!
//! A paired device (a Mac with the helper in mac/) always calls here, so it needs no open port. It keeps one
//! question pending, "what is new?" (/wait), and gets the answer when something is copied here, or when
//! somebody here pastes a file that is still over there; it then sends that file (/want). What was copied
//! over there it tells with /clip. Who may call, and the pairing: `pair`.
//!
//! A copy is told of, not sent: short text comes along, pictures follow at once, files when they are pasted.
//! Both sides say how long ago a copy was made instead of when, so no clocks have to agree.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustls::ServerConfig;
use serde_json::{Map, Value, json};

use super::copy::{Bytes, HTML, PNG, RTF, SHARED, TEXT, list_inside, open_inside, split_path};
use super::data::{GNOME_FILES, KDE_CUT, TEXT_MIMES, URI_LIST, files_content, image_content, mark_secret, paths_of, text_content};
use super::lan::{Beacon, Lan, lan};
use super::mount::{Entry, Mount};
use super::pair::{Devices, Identity, News, PairHost, clean_name};
use super::tree::{Asked, Source, Tree};
use super::want::{AGAIN, Want};
use super::{Board, Content, Copy, Data, Device, Latest, Selection, Told, now};
use crate::dns::Txt;
use crate::http::{Head, Http, Next, headers, reason};
use crate::serve::{Place, Places, Server, listen_near};
use crate::sock;
use crate::tls::{Got, Tls};
use crate::upload::Headers;
use crate::util::{Lock, computer_name, sha256, sha256_hex, unbase64, unix_time};
use crate::web::query_value;
use crate::{Error, Result};

pub const CLIP_PORT: u16 = 8774;
/// How long a question stays pending
const WAIT: f64 = 50.0;
/// Between two questions a device is still there
const GRACE: f64 = 8.0;
/// Is the one that asked still there?
const CHECK: f64 = 4.0;
/// For a device to ask once more, and hear that it was removed
const FAREWELL: Duration = Duration::from_secs(3);
/// For the handshake, and once more for the question
const HELLO: Duration = Duration::from_secs(10);
/// The longest that a device may stop taking what it asked for
const STALL: Duration = Duration::from_secs(40);
/// Some programs put what was copied on the clipboard once more, at once. Later the user has done it.
const ECHO: f64 = 2.0;
const MAX_JSON: u64 = 8 << 20;
const MAX_PAIR: u64 = 64 << 10;
const MAX_TEXT: usize = 64 << 20;
const MAX_RICH: usize = 4 << 20;
const MAX_IMAGE: usize = 256 << 20;
const MAX_FILES: usize = 1000;
/// A picture up to this size is fetched before anybody pastes it
const FETCH_NOW: u64 = 16 << 20;
/// Copies whose files can still be fetched
const KEEP: usize = 4;

/// Where and how we are found: `Network::default()` but for tests
pub struct Network {
    /// Another one if this is taken: devices look for us
    pub port: u16,
    pub name: Box<dyn Fn() -> String + Send + Sync>,
    pub lan: Box<dyn Fn() -> Option<Lan> + Send + Sync>,
}

impl Default for Network {
    fn default() -> Network {
        Network { port: CLIP_PORT, name: Box::new(computer_name), lan: Box::new(lan) }
    }
}

/// A paired device, as far as it is here now
struct Peer {
    /// Of its questions only the last one counts
    turn: u64,
    waiting: u32,
    last: f64,
    wants: Vec<Arc<Want>>,
}

impl Peer {
    fn online(&self) -> bool {
        self.waiting > 0 || now() - self.last < GRACE
    }

    fn end(&self, why: &str) {
        self.wants.iter().for_each(|want| want.finish(Err(why)));
    }
}

/// What the devices are to hear of
struct Fresh {
    copy: Arc<Copy>,
    /// When it was copied, or put on the clipboard once more
    at: f64,
}

#[derive(Default)]
struct State {
    /// Somebody can call
    running: bool,
    error: String,
    port: u16,
    peers: HashMap<String, Peer>,
    turns: u64,
    online: Vec<String>,
    copies: VecDeque<Arc<Copy>>,
    /// Counts the copies, and goes on after a restart
    seq: i64,
    fresh: Option<Fresh>,
    /// The last text that went either way, and when
    last: Option<([u8; 32], f64)>,
    /// Removed, but not told yet, and until when they may ask
    leaving: HashMap<String, Instant>,
    /// The keeper has something to do
    look: bool,
    /// The share is dropped
    over: bool,
}

impl State {
    /// It is not one of ours any more. If it is here it is to hear so with its next question.
    fn dismiss(&mut self, id: &str) {
        if let Some(peer) = self.peers.remove(id) {
            peer.end("that device was removed");
            if peer.online() {
                self.leaving.insert(id.into(), Instant::now() + FAREWELL);
            }
        }
    }
}

struct Shared {
    folder: PathBuf,
    board: Arc<dyn Board>,
    latest: Arc<Latest>,
    mount_at: PathBuf,
    told: Arc<dyn Told>,
    net: Network,
    known: Arc<Devices>,
    /// Made when it is needed
    pairing: Mutex<Option<Arc<PairHost>>>,
    me: Mutex<Option<Arc<Identity>>>,
    state: Mutex<State>,
    changed: Condvar,
    mount: Mutex<Option<Arc<Mount>>>,
    /// The copy that was last taken from each device. Held while one is taken.
    taken: Mutex<HashMap<String, String>>,
    /// Held during a start or stop: is it wanted, and the server
    control: Mutex<(bool, Option<Server>)>,
    /// Questions that are being answered
    answering: AtomicU64,
}

/// What a caller hears instead of what it asked for. None: nothing, the connection is over.
struct Refusal(Option<(u16, String)>);

type Answered<T = ()> = std::result::Result<T, Refusal>;

fn refuse(status: u16, text: impl Into<String>) -> Refusal {
    Refusal(Some((status, text.into())))
}

fn gone() -> Refusal {
    refuse(404, "that is no longer there")
}

impl From<io::Error> for Refusal {
    fn from(e: io::Error) -> Refusal {
        log::debug!("the shared clipboard: {e}");
        Refusal(None)
    }
}

/// One question of another device
struct Call<'a> {
    http: Http<Tls>,
    headers: Headers,
    query: String,
    place: &'a Arc<Place>,
}

impl Call<'_> {
    fn value(&self, name: &str) -> String {
        query_value(&self.query, name).unwrap_or_default()
    }

    /// A number in the query
    fn number<T: std::str::FromStr>(&self, name: &str, default: T) -> Answered<T> {
        query_value(&self.query, name).map_or(Ok(default), |n| n.parse().map_err(|_| refuse(400, format!("unreadable {name}"))))
    }

    /// The message that comes with it, all of it within `time`
    fn message(&mut self, limit: u64, time: Duration) -> Answered<Value> {
        self.http.expect_body(&self.headers, limit).map_err(|_| refuse(400, "too large"))?;
        let (end, mut raw) = (Instant::now() + time, Vec::new());
        loop {
            match self.http.next(Some(end.saturating_duration_since(Instant::now()))) {
                Ok(Next::Data(piece)) => raw.extend_from_slice(piece),
                Ok(Next::End) => break,
                Ok(Next::Eof | Next::Idle) => return Err(Refusal(None)),
                Err(e) => return Err(refuse(400, e.to_string())),
            }
        }
        if raw.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&raw).ok().filter(Value::is_object).ok_or_else(|| refuse(400, "not a message"))
    }

    fn begin(&mut self, status: u16, kind: &str, size: u64) -> io::Result<()> {
        let head = format!("HTTP/1.1 {status} {}\r\nContent-Type: {kind}\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n", reason(status));
        self.http.conn.write(&[head.as_bytes()])
    }

    fn json(&mut self, msg: &Value) -> Answered {
        let raw = msg.to_string();
        self.begin(200, "application/json", raw.len() as u64)?;
        Ok(self.http.conn.write(&[raw.as_bytes()])?)
    }

    fn bytes(&mut self, raw: &[u8]) -> Answered {
        self.begin(200, "application/octet-stream", raw.len() as u64)?;
        // In pieces: encrypted, all of it would take as much memory again
        raw.chunks(256 << 10).try_for_each(|piece| Ok(self.http.conn.write(&[piece])?))
    }

    fn file(&mut self, mut file: File, offset: u64) -> Answered {
        let size = file.metadata()?.len();
        let mut left = size.checked_sub(offset).ok_or_else(|| refuse(400, "beyond the end"))?;
        file.seek(SeekFrom::Start(offset))?;
        self.begin(200, "application/octet-stream", left)?;
        let mut buf = vec![0; 256 << 10];
        while left > 0 {
            let n = file.read(&mut buf[..left.min(256 << 10) as usize])?;
            if n == 0 {
                return Err(io::Error::other("the file has become shorter").into());
            }
            self.http.conn.write(&[&buf[..n]])?;
            left -= n as u64;
        }
        Ok(())
    }

    /// While it waits for an answer it sends nothing: whatever comes is the end of the connection.
    fn hung_up(&mut self) -> bool {
        self.http.wait(Duration::ZERO) != Got::Idle
    }
}

impl Shared {
    fn wait_on<'a>(&self, state: MutexGuard<'a, State>, time: Duration) -> MutexGuard<'a, State> {
        self.changed.wait_timeout(state, time).unwrap_or_else(PoisonError::into_inner).0
    }

    /// Have the keeper look at everything now.
    fn look(&self) {
        self.state.hold().look = true;
        self.changed.notify_all();
    }

    // ------------------------------------------------------------------------------------------- control

    fn me(&self) -> Result<Arc<Identity>> {
        let mut me = self.me.hold();
        if me.is_none() {
            *me = Some(Arc::new(Identity::load(&self.folder)?));
        }
        me.clone().ok_or_else(|| Error::bad("no certificate"))
    }

    fn pairing(&self) -> Option<Arc<PairHost>> {
        self.pairing.hold().clone()
    }

    /// Listen while there is somebody who may call, and only then.
    fn sync(self: &Arc<Self>) {
        let before = self.outside();
        {
            let mut control = self.control.hold();
            let (on, server) = &mut *control;
            let leaving = || self.state.hold().leaving.values().any(|end| *end > Instant::now());
            let somebody = || !self.known.is_empty() || self.pairing().is_some_and(|p| p.is_open()) || leaving();
            let wanted = *on && somebody();
            if wanted && server.is_none() {
                match self.listen() {
                    Ok(new) => {
                        let mut state = self.state.hold();
                        (state.running, state.port, state.error) = (true, new.port(), String::new());
                        *server = Some(new);
                    }
                    Err(e) => {
                        let error = format!("Paired devices cannot call: {e}");
                        let mut state = self.state.hold();
                        if state.error != error {
                            log::warn!("Shared clipboard: {error}");
                            state.error = error;
                        }
                    }
                }
            } else if !wanted {
                self.state.hold().error.clear();
                if let Some(server) = server.take() {
                    self.shut(server);
                }
            }
        }
        if self.outside() != before {
            self.told.state();
        }
    }

    /// What others can see of the state
    fn outside(&self) -> (bool, String) {
        let state = self.state.hold();
        (state.running, state.error.clone())
    }

    fn listen(self: &Arc<Self>) -> Result<Server> {
        let config = self.me()?.server_config()?;
        let at = |any: std::net::IpAddr| -> io::Result<TcpListener> {
            listen_near((any, self.net.port).into(), |sock| {
                let _ = sock.set_only_v6(false);
                sock::tune(sock);
            })
        };
        let listener = at(Ipv6Addr::UNSPECIFIED.into()).or_else(|_| at(Ipv4Addr::UNSPECIFIED.into()))?;
        let shared = self.clone();
        Server::start("clip-server", listener, Places::new(64, 24), move |sock, place| shared.talk(sock, &config, place))
    }

    fn shut(&self, mut server: Server) {
        {
            let mut state = self.state.hold();
            state.running = false;
            state.peers.drain().for_each(|(_, peer)| peer.end("the shared clipboard was turned off"));
            state.fresh = None;
        }
        self.changed.notify_all();
        // Before anything else, so that no program waits for a file that does not come any more
        let mount = self.mount.hold().take();
        drop(mount);
        // The questions that are pending are answered now
        let end = Instant::now() + Duration::from_secs(1);
        while self.answering.load(Ordering::Acquire) > 0 && Instant::now() < end {
            thread::sleep(Duration::from_millis(10));
        }
        server.stop();
    }

    /// Sees to all that nobody asks for: until the share is dropped.
    fn keep(self: &Arc<Self>) {
        let mut beacon: Option<Beacon> = None;
        let mut said = None;
        loop {
            // While it is on, another program may change the list of devices
            let pairing = self.pairing().is_some_and(|p| p.is_open());
            let on = self.control.hold().0;
            let end = Instant::now() + Duration::from_secs(if pairing || !self.state.hold().leaving.is_empty() { 1 } else if on { 5 } else { 3600 });
            let mut state = self.state.hold();
            while !state.look && !state.over && Instant::now() < end {
                state = self.wait_on(state, end.saturating_duration_since(Instant::now()));
            }
            if state.over {
                return;
            }
            state.look = false;
            drop(state);
            if let Some(pairing) = self.pairing() {
                pairing.tick();
            }
            self.look_around();
            self.sync();
            let (running, port) = {
                let state = self.state.hold();
                (state.running, state.port)
            };
            let place = running.then(|| Some(((self.net.lan)()?, port, self.txt()))).flatten();
            if place != said {
                beacon = None; // says goodbye
                said = place;
                if let (Some((on, port, txt)), Ok(me)) = (&said, self.me()) {
                    match Beacon::start(on, &me.id, *port, txt.clone()) {
                        Ok(new) => beacon = Some(new),
                        Err(e) => {
                            log::debug!("cannot be found on {}: {e}", on.name);
                            said = None;
                        }
                    }
                }
            }
            let _ = &beacon;
        }
    }

    /// What the network is told: a name only while a device is to be paired
    fn txt(&self) -> Txt {
        let mut txt = Txt::from([("v".into(), "1".into())]);
        if self.pairing().is_some_and(|p| p.is_open()) {
            txt.extend([("pair".into(), "1".into()), ("name".into(), clean_name(&(self.net.name)()))]);
        }
        txt
    }

    /// Tell if a device has come or gone. Another program may have removed one.
    fn look_around(&self) {
        let here: Vec<String> = self.state.hold().peers.keys().cloned().collect();
        let gone: Vec<String> = here.into_iter().filter(|id| self.known.get(id).is_none()).collect();
        let changed = {
            let state = &mut *self.state.hold();
            gone.iter().for_each(|id| state.dismiss(id));
            state.leaving.retain(|_, end| *end > Instant::now());
            let mut online: Vec<String> = state.peers.iter().filter(|(_, p)| p.online()).map(|(id, _)| id.clone()).collect();
            online.sort();
            std::mem::replace(&mut state.online, online.clone()) != online
        };
        if changed || !gone.is_empty() {
            self.changed.notify_all();
            self.told.state();
        }
    }

    fn remove(&self, id: &str, tell: bool) -> bool {
        let was = self.known.remove(id).unwrap_or_else(|e| {
            log::warn!("Removing a device: {e}");
            false
        });
        {
            let mut state = self.state.hold();
            state.dismiss(id);
            if !tell {
                state.leaving.remove(id);
            }
        }
        self.changed.notify_all();
        self.told.state();
        // It may be just between two questions, and would not find out any more once nobody listens
        let mut state = self.state.hold();
        while let Some(end) = state.leaving.get(id).copied().filter(|end| *end > Instant::now()) {
            state = self.wait_on(state, end.saturating_duration_since(Instant::now()));
        }
        state.leaving.remove(id);
        was
    }

    // -------------------------------------------------------------------------------------- copied here

    fn local_change(&self, sel: &Selection) {
        if sel.mimes.is_empty() || sel.token().is_some() {
            return;
        }
        self.latest.copied(sel.at);
        if !self.state.hold().running || self.known.is_empty() {
            return;
        }
        let copy = if self.board.is_secret(sel) { Copy::new(sel.at, Content::new(), Vec::new()) } else { self.read(sel) };
        let digest = match copy.data.get(TEXT) {
            Some(Data::Ready(text)) => Some(sha256(text)),
            _ => None,
        };
        let mut state = self.state.hold();
        let echo = digest.is_some_and(|new| state.last.is_some_and(|(last, at)| last == new && (sel.at - at).abs() < ECHO));
        if echo {
            // What the devices are to hear of is still what is on the clipboard
            if let Some(fresh) = &mut state.fresh {
                fresh.at = fresh.at.max(sel.at);
            }
        } else if sel.at >= self.latest.at() && state.fresh.as_ref().is_none_or(|fresh| fresh.at <= sel.at) {
            // Nothing newer has come from elsewhere while it was read
            state.last = digest.map(|digest| (digest, sel.at));
            state.fresh = None;
            if !copy.is_empty() {
                let copy = Arc::new(copy);
                state.copies.push_back(copy.clone());
                if state.copies.len() > KEEP {
                    state.copies.pop_front();
                }
                state.fresh = Some(Fresh { copy, at: sel.at });
                state.seq += 1;
            }
        }
        drop(state);
        self.changed.notify_all();
    }

    /// What others can use of it
    fn read(&self, sel: &Selection) -> Copy {
        let none = || Copy::new(sel.at, Content::new(), Vec::new());
        let read = |mime: &str, limit| sel.has(mime).then(|| self.board.read(sel, mime, limit, super::wayland::SILENCE)).flatten();
        if let Some(list) = read(URI_LIST, MAX_RICH) {
            if read(KDE_CUT, 16).as_deref() == Some(b"1") || read(GNOME_FILES, MAX_RICH).is_some_and(|l| l.starts_with(b"cut\n")) {
                return none(); // the files are about to be moved
            }
            let all = paths_of(&list);
            // Those that are still elsewhere are not ours to give
            let files: Vec<_> = all.iter().filter(|p| !p.starts_with(&self.mount_at) && p.exists()).cloned().collect();
            if !files.is_empty() {
                return Copy::new(sel.at, Content::new(), files);
            } else if !all.is_empty() {
                return none();
            }
        }
        let mut data = Content::new();
        if let Some(text) = self.board.read_text(sel, MAX_TEXT).filter(|text| !text.is_empty()) {
            data.insert(TEXT.into(), text.into());
            for mime in [HTML, RTF] {
                if let Some(raw) = read(mime, MAX_RICH).filter(|raw| !raw.is_empty()) {
                    data.insert(mime.into(), raw.into());
                }
            }
        }
        if sel.has(PNG) {
            let (board, sel) = (self.board.clone(), sel.clone());
            data.insert(PNG.into(), Data::once(move || {
                board.read(&sel, PNG, MAX_IMAGE, super::wayland::SILENCE).filter(|raw| !raw.is_empty())
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "something else was copied since"))
            }));
        }
        Copy::new(sel.at, data, Vec::new())
    }

    // ---------------------------------------------------------------------------------- their questions

    fn talk(self: &Arc<Self>, sock: TcpStream, config: &Arc<ServerConfig>, place: &Arc<Place>) -> Result<()> {
        let mut tls = Tls::accept(sock, config.clone(), place.stop.clone(), HELLO)?;
        tls.set_write_timeout(STALL);
        let id = tls.peer_certificate().map(|cert| sha256_hex(cert));
        let known = || id.as_ref().and_then(|id| self.known.get(id));
        // A device of ours is not sent away for a stranger
        let _busy = known().map(|_| place.busy());
        if id.is_none() && !self.pairing().is_some_and(|p| p.is_open()) {
            return Ok(());
        }
        let mut http = Http::new(tls);
        let Head::Lines(lines) = http.head(HELLO)? else { return Ok(()) };
        let mut first = lines.first().map(String::as_str).unwrap_or_default().split_whitespace();
        let (Some(method), Some(target)) = (first.next(), first.next()) else { return Ok(()) };
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut call = Call { http, headers: headers(&lines[1..])?, query: query.into(), place };
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        log::debug!("the shared clipboard: {method} {path} from {}", place.remote);
        let known = known();
        if known.is_none() {
            self.look_around(); // it may have been removed a moment ago
        }
        let done = match (method, &parts[..], known, id) {
            ("POST", ["pair", step], ..) => self.pair(&mut call, step),
            ("GET", ["wait"], Some(device), _) => self.wait(&mut call, &device),
            ("GET", ["wait"], None, Some(id)) if self.state.hold().leaving.contains_key(&id) => self.farewell(&mut call, &id),
            (_, _, None, _) => Err(refuse(401, "not paired")),
            ("POST", ["bye"], Some(device), _) => {
                let done = call.json(&json!({}));
                log::info!("{} no longer shares its clipboard with this device", device.name);
                self.remove(&device.id, false);
                self.look();
                done
            }
            ("POST", ["clip"], Some(device), _) => {
                call.message(MAX_JSON, STALL).and_then(|msg| self.take(&device, &msg)).and_then(|()| call.json(&json!({})))
            }
            ("PUT", ["want", ticket], Some(device), _) => self.arrives(&mut call, &device, ticket),
            ("GET", ["clip", id, what], ..) => self.give(&mut call, id, what),
            _ => Err(refuse(404, "no such thing")),
        };
        if let Err(Refusal(Some((status, text)))) = done {
            log::debug!("the shared clipboard: {method} {path}: {status} {text}");
            call.begin(status, "text/plain; charset=utf-8", text.len() as u64)?;
            call.http.conn.write(&[text.as_bytes()])?;
        }
        Ok(())
    }

    fn pair(&self, call: &mut Call, step: &str) -> Answered {
        let msg = call.message(MAX_PAIR, HELLO)?;
        let pairing = self.pairing().ok_or_else(|| refuse(403, "open “Pair a Mac” on the other device first"))?;
        let _busy = call.place.busy(); // the user compares the digits
        let remote = call.place.remote.clone();
        let answer = pairing.handle(step, &msg, &remote, &mut || call.hung_up()).map_err(|e| refuse(403, e.to_string()))?;
        call.json(&answer)
    }

    fn farewell(&self, call: &mut Call, id: &str) -> Answered {
        let done = call.json(&json!({"bye": true}));
        {
            let mut state = self.state.hold();
            state.peers.remove(id);
            state.leaving.remove(id);
        }
        self.changed.notify_all();
        done
    }

    /// What is new for this device, as soon as something is
    fn wait(&self, call: &mut Call, device: &Device) -> Answered {
        let after = call.number("after", -1i64)?;
        struct Counted<'a>(&'a AtomicU64);
        impl Drop for Counted<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        self.answering.fetch_add(1, Ordering::AcqRel);
        let _answering = Counted(&self.answering);
        let turn = {
            let state = &mut *self.state.hold();
            if !state.running {
                return Err(Refusal(None));
            }
            state.turns += 1;
            let peer = state.peers.entry(device.id.clone()).or_insert_with(|| Peer { turn: 0, waiting: 0, last: now(), wants: Vec::new() });
            (peer.turn, peer.waiting) = (state.turns, peer.waiting + 1);
            peer.turn
        };
        self.changed.notify_all(); // ends the one before
        self.look_around();
        let news = self.news(call, device, after, turn);
        if let Some(peer) = self.state.hold().peers.get_mut(&device.id) {
            (peer.waiting, peer.last) = (peer.waiting.saturating_sub(1), now());
        }
        match news? {
            Some((seq, copy, wants)) => {
                let clip = copy.and_then(|copy| copy.describe().ok()); // an error: the files are gone
                call.json(&json!({"seq": seq, "clip": clip, "wants": wants}))
            }
            None if self.known.get(&device.id).is_none() => self.farewell(call, &device.id),
            None => call.json(&json!({"seq": after, "wants": [], "bye": false})),
        }
    }

    /// None: it is not for this question to answer that.
    #[allow(clippy::type_complexity)]
    fn news(&self, call: &mut Call, device: &Device, after: i64, turn: u64) -> Answered<Option<(i64, Option<Arc<Copy>>, Vec<Value>)>> {
        let end = now() + WAIT;
        loop {
            if call.hung_up() {
                return Err(Refusal(None));
            }
            // Looked up before each answer: another program may have removed it
            let known = self.known.get(&device.id).is_some();
            let state = self.state.hold();
            let Some(peer) = state.peers.get(&device.id).filter(|peer| peer.turn == turn && known && state.running) else { return Ok(None) };
            // It does not know where we are (it or we have just started): tell it, no more than that
            let unknown = after < 0 || after > state.seq;
            let fresh = state.fresh.as_ref().filter(|fresh| !unknown && state.seq != after && fresh.at >= self.latest.at());
            let wants: Vec<Value> = peer.wants.iter().filter_map(|want| want.question(now())).collect();
            if unknown || fresh.is_some() || !wants.is_empty() || now() >= end {
                return Ok(Some((state.seq, fresh.map(|fresh| fresh.copy.clone()), wants)));
            }
            let longest = if peer.wants.is_empty() { CHECK } else { AGAIN };
            drop(self.wait_on(state, Duration::from_secs_f64((end - now()).clamp(0.01, longest))));
        }
    }

    /// Something of a copy that was made here
    fn give(&self, call: &mut Call, id: &str, what: &str) -> Answered {
        let copy = self.state.hold().copies.iter().find(|copy| copy.id == id).cloned().ok_or_else(gone)?;
        if what == "type" {
            let raw = copy.data.get(&call.value("type")).and_then(|data| data.get().ok()).ok_or_else(gone)?;
            return call.bytes(&raw);
        }
        let top = copy.files.get(call.number("n", 0usize)?).ok_or_else(gone)?;
        match what {
            "list" => {
                let list = list_inside(top).map_err(|e| if let Error::Io(_) = e { gone() } else { refuse(403, e.to_string()) })?;
                call.json(&json!({"files": list.iter().map(|item| item.to_json()).collect::<Vec<_>>()}))
            }
            "file" => {
                let (path, offset) = (call.value("path"), call.number("offset", 0u64)?);
                call.file(open_inside(top, &path).map_err(|_| gone())?, offset)
            }
            _ => Err(gone()),
        }
    }

    /// Something that is pasted here comes in.
    fn arrives(&self, call: &mut Call, device: &Device, ticket: &str) -> Answered {
        let wants = self.state.hold().peers.get(&device.id).map(|peer| peer.wants.clone()).unwrap_or_default();
        let want = wants.into_iter().find(|want| want.begin(ticket)).ok_or_else(gone)?;
        if let Some(why) = call.headers.get("X-Gone").filter(|why| !why.is_empty()) {
            want.finish(Err(&clean_name(why)));
            return call.json(&json!({}));
        }
        if call.http.expect_body(&call.headers, u64::MAX).is_err() {
            want.finish(Err("it sent nothing sensible"));
            return Err(refuse(400, "unreadable"));
        }
        let mut some = false;
        let broke = loop {
            match call.http.next(Some(STALL)) {
                Ok(Next::Data(piece)) => {
                    some = true;
                    if !want.feed(piece.to_vec()) {
                        return Err(Refusal(None)); // the paste was cancelled: closing the connection says so
                    }
                }
                Ok(Next::End) => break None,
                Ok(Next::Eof | Next::Idle) => break Some("the connection broke"),
                Err(_) => break Some("it sent nothing sensible"),
            }
        };
        match broke {
            None => {
                want.finish(Ok(()));
                call.json(&json!({}))
            }
            Some(why) => {
                if some { want.finish(Err(why)) } else { want.retry() }
                self.changed.notify_all();
                Err(Refusal(None))
            }
        }
    }

    // ------------------------------------------------------------------------------------- copied there

    /// Something was copied on a paired device.
    fn take(self: &Arc<Self>, device: &Device, msg: &Value) -> Answered {
        let age = msg.get("age").map_or(Some(0.0), Value::as_f64).ok_or_else(|| refuse(400, "not a time"))?;
        let at = now() - age.max(0.0);
        let id = msg.get("id").and_then(Value::as_str).filter(|id| split_path(id).is_some_and(|parts| parts.len() == 1))
            .ok_or_else(|| refuse(400, "not a copy"))?;
        if at <= self.latest.at() {
            log::debug!("{}: something newer was copied since", device.name);
            return Ok(());
        }
        let mut data: HashMap<&str, Bytes> = HashMap::new();
        let entries = |key| msg.get(key).and_then(Value::as_object).into_iter().flatten();
        for (mime, raw) in entries("data") {
            if let Some(mime) = SHARED.into_iter().find(|m| m == mime) {
                data.insert(mime, Arc::new(raw.as_str().filter(|raw| raw.len() % 4 == 0).and_then(unbase64).ok_or_else(|| refuse(400, "unreadable data"))?));
            }
        }
        let types: HashMap<&str, i64> = entries("types").map(|(mime, size)| (mime.as_str(), size.as_i64().unwrap_or(-1))).collect();
        let files = msg.get("files").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        // A device that did not get our answer tells us again, maybe while we are still at it. It took another time to
        // come, so it can look newer than what is here. Files can be gone meanwhile with the folder they were in
        let mut taken = self.taken.hold();
        let here = || files.is_empty() || self.mount.hold().as_ref().is_some_and(|m| m.has(id));
        if taken.get(&device.id).is_some_and(|last| last == id) && here() {
            log::debug!("{}: that is here already", device.name);
            return Ok(());
        }
        let made = if files.is_empty() { Ok(self.types(device, id, &data, &types)) } else { self.files(device, id, files) };
        let put = made.and_then(|(content, what)| {
            if content.is_empty() {
                return Ok(None);
            }
            Ok(self.latest.put(at, || self.board.offer(content))?.map(|_| what))
        });
        if let Ok(Some(_)) = put {
            taken.insert(device.id.clone(), id.into());
        }
        drop(taken);
        match put {
            Ok(None) => Ok(()),
            Ok(Some(what)) => {
                {
                    let mut state = self.state.hold();
                    if state.fresh.as_ref().is_none_or(|fresh| fresh.at <= at) {
                        // What was copied here before is no longer the newest
                        state.fresh = None;
                        state.last = data.get(TEXT).map(|text| (sha256(text), now()));
                    }
                }
                log::info!("The clipboard of {}: {}", device.name, if files.is_empty() { &what } else { "files" });
                self.told.copied(&device.name, &what);
                Ok(())
            }
            Err(e) => {
                log::warn!("The clipboard of {}: {e}", device.name);
                self.told.notice(&format!("What was copied on {} cannot be pasted here: {e}", device.name));
                Err(refuse(403, e.to_string()))
            }
        }
    }

    fn types(self: &Arc<Self>, device: &Device, id: &str, data: &HashMap<&str, Bytes>, types: &HashMap<&str, i64>) -> (Content, String) {
        let get = |mime: &'static str| data.get(mime).map(|raw| Data::Ready(raw.clone())).unwrap_or_else(|| {
            let source: Arc<dyn Source> = Arc::new(Other { shared: self.clone(), device: device.id.clone() });
            let question = Map::from_iter([("id".into(), id.into()), ("kind".into(), "type".into()), ("type".into(), mime.into())]);
            Data::once(move || Asked::new(&source, question.clone())?.all(MAX_IMAGE))
        });
        let mut content = Content::new();
        if let Some(size) = types.get(PNG) {
            let picture = get(PNG);
            content.extend(image_content(PNG, picture.clone()));
            if matches!(picture, Data::Later(_)) && *size <= FETCH_NOW as i64 {
                let fetch = move || if let Err(e) = picture.get() { log::debug!("fetching a picture: {e}") };
                let _ = thread::Builder::new().name("clip-fetch".into()).spawn(fetch);
            }
        }
        if types.contains_key(TEXT) {
            match get(TEXT) {
                Data::Ready(text) => content.extend(text_content(&String::from_utf8_lossy(&text))),
                later => content.extend(TEXT_MIMES.map(|mime| (mime.to_string(), later.clone()))),
            }
            content.extend([HTML, RTF].into_iter().filter(|mime| types.contains_key(mime)).map(|mime| (mime.to_string(), get(mime))));
        }
        (content, if types.contains_key(TEXT) { "text" } else { "picture" }.into())
    }

    fn files(self: &Arc<Self>, device: &Device, id: &str, files: &[Value]) -> Result<(Content, String)> {
        let source: Arc<dyn Source> = Arc::new(Other { shared: self.clone(), device: device.id.clone() });
        let mut entries: Vec<Entry> = Vec::new();
        let mut used = HashSet::new();
        for (n, f) in files.iter().take(MAX_FILES).enumerate() {
            let Some(mut entry) = Tree::top(source.clone(), id, n, f) else { continue };
            entry.name = unused(&entry.name, &used);
            used.insert(entry.name.clone());
            entries.push(entry);
        }
        if entries.is_empty() {
            return Ok((Content::new(), String::new()));
        }
        let what = if let [one] = &entries[..] { one.name.clone() } else { format!("{} files", entries.len()) };
        let picture = entries.iter().map(|e| e.size).fold(0, u64::saturating_add) <= FETCH_NOW;
        let paths = self.mount()?.publish(id, entries);
        let mut content = files_content(&paths, picture, false);
        if !content.is_empty() {
            mark_secret(&mut content); // a clipboard manager must not load it all to have it in its history
        }
        Ok((content, what))
    }

    fn mount(&self) -> Result<Arc<Mount>> {
        let mut mount = self.mount.hold();
        if !self.state.hold().running {
            return Err(Error::bad("the shared clipboard was turned off"));
        }
        if mount.as_ref().is_none_or(|m| !m.works()) {
            *mount = None; // unmounted first
            *mount = Some(Arc::new(Mount::start(&self.mount_at)?));
        }
        mount.clone().ok_or_else(|| Error::bad("no folder"))
    }
}

/// This name, or one like it that is not taken: "a 2.txt"
fn unused(name: &str, used: &HashSet<String>) -> String {
    let (stem, end) = name.char_indices().skip(1).find(|(_, c)| *c == '.').map_or((name, ""), |(dot, _)| name.split_at(dot));
    let others = (2..).map(|k| format!("{stem} {k}{end}"));
    std::iter::once(name.to_string()).chain(others).find(|name| !used.contains(name)).unwrap_or_default()
}

/// A paired device as the one who has something
struct Other {
    shared: Arc<Shared>,
    device: String,
}

impl Source for Other {
    fn ask(&self, question: Map<String, Value>) -> io::Result<Arc<Want>> {
        let want = Arc::new(Want::new(question));
        match self.shared.state.hold().peers.get_mut(&self.device).filter(|peer| peer.online()) {
            Some(peer) => peer.wants.push(want.clone()),
            None => return Err(io::Error::new(io::ErrorKind::HostUnreachable, "that device is not there")),
        }
        self.shared.changed.notify_all();
        Ok(want)
    }

    fn forget(&self, want: &Arc<Want>) {
        if let Some(peer) = self.shared.state.hold().peers.get_mut(&self.device) {
            peer.wants.retain(|w| !Arc::ptr_eq(w, want));
        }
    }
}

// ------------------------------------------------------------------------------------------- for the hub

/// The clipboard, shared with the paired devices. Its functions may be called from any thread, but not from
/// one that `Told` was called on: they may wait for it. When it is dropped it is stopped.
pub struct Share {
    shared: Arc<Shared>,
    keeper: Mutex<Option<JoinHandle<()>>>,
}

impl Share {
    /// `folder` has the certificate and the list of devices, and `mount` is for the files that are still on
    /// another device. Nothing happens before `start`, and no file is made before it is needed.
    pub fn new(folder: &Path, board: Arc<dyn Board>, latest: Arc<Latest>, mount: &Path, told: Arc<dyn Told>) -> Arc<Share> {
        Self::with(folder, board, latest, mount, told, Network::default())
    }

    pub fn with(folder: &Path, board: Arc<dyn Board>, latest: Arc<Latest>, mount: &Path, told: Arc<dyn Told>, net: Network) -> Arc<Share> {
        let state = State { seq: (unix_time() * 1000.0) as i64, port: net.port, ..State::default() };
        let shared = Arc::new(Shared {
            folder: folder.into(), board, latest, mount_at: mount.into(), told, net, known: Arc::new(Devices::new(&folder.join("devices.json"))),
            pairing: Mutex::default(), me: Mutex::default(), state: Mutex::new(state), changed: Condvar::new(), mount: Mutex::default(), taken: Mutex::default(),
            control: Mutex::default(), answering: AtomicU64::new(0),
        });
        let keeper = shared.clone();
        let keeper = thread::Builder::new().name("clip-keeper".into()).spawn(move || keeper.keep())
            .inspect_err(|e| log::warn!("The shared clipboard: {e}")).ok();
        Arc::new(Share { shared, keeper: Mutex::new(keeper) })
    }

    /// Share from now on. It listens only while a device is paired, or is to be. Nothing changes if it does
    /// already. See `error` for whether it worked; if not, it is tried again.
    pub fn start(&self) {
        self.shared.control.hold().0 = true;
        self.shared.sync();
        self.shared.look();
    }

    /// Files of other devices that are being pasted end with an error.
    pub fn stop(&self) {
        self.shared.control.hold().0 = false;
        if let Some(pairing) = self.shared.pairing() {
            pairing.close();
        }
        self.shared.sync();
        self.shared.look();
    }

    /// Devices can call now
    pub fn running(&self) -> bool {
        self.shared.state.hold().running
    }

    /// Why they cannot although there are some; else empty
    pub fn error(&self) -> String {
        self.shared.state.hold().error.clone()
    }

    pub fn port(&self) -> u16 {
        self.shared.state.hold().port
    }

    /// Something was copied here: to be called for every change, by one thread. It is read here, which may
    /// take a while. What we have put there ourselves is no news.
    pub fn local_change(&self, selection: &Selection) {
        self.shared.local_change(selection);
    }

    /// The paired devices, and which of them are here
    pub fn devices(&self) -> Vec<Device> {
        let mut all = self.shared.known.all();
        let state = self.shared.state.hold();
        all.iter_mut().for_each(|d| d.online = state.peers.get(&d.id).is_some_and(Peer::online));
        all
    }

    /// Let a device pair. It is found, and may ask, until then or until `close_pairing`. `Told::pair` is called
    /// when one does, and `pair_end` when that is over: also without the other one before it, when the window
    /// closes. After a "no" the window stays open for the next try. It has to be started before.
    pub fn open_pairing(&self, time: Duration) -> Result<()> {
        let shared = &self.shared;
        if !shared.control.hold().0 {
            return Err(Error::bad("The shared clipboard is off"));
        }
        let host = {
            let mut pairing = shared.pairing.hold();
            if pairing.is_none() {
                // Not the other way round as well: each would keep the other one for good
                let of = Arc::downgrade(shared);
                let name = move || of.upgrade().map(|s| (s.net.name)()).unwrap_or_default();
                let of = Arc::downgrade(shared);
                *pairing = Some(Arc::new(PairHost::new(shared.me()?, name, shared.known.clone(), move |news| {
                    let Some(shared) = of.upgrade() else { return };
                    match news {
                        News::Asked { name, digits, .. } => shared.told.pair(&name, &digits),
                        News::Ended { device, why } => {
                            if let Some(device) = &device {
                                log::info!("Paired with {}", device.name);
                                shared.told.state();
                            }
                            shared.told.pair_end(device.as_ref().map(|d| d.name.as_str()), &why);
                            shared.look();
                        }
                    }
                })));
            }
            pairing.clone().ok_or_else(|| Error::bad("no pairing"))?
        };
        host.open(time);
        shared.sync();
        shared.look();
        match self.error() {
            error if error.is_empty() => Ok(()),
            error => {
                host.close();
                Err(Error::bad(error))
            }
        }
    }

    /// The user does not want it any more: `pair_end` follows with nothing to say.
    pub fn close_pairing(&self) {
        if let Some(pairing) = self.shared.pairing() {
            pairing.close();
        }
        self.shared.sync();
    }

    /// Are the digits the same on both devices? Nothing happens if there is nothing to answer any more.
    pub fn answer(&self, same: bool) {
        if let Some(pairing) = self.shared.pairing() {
            pairing.answer(same);
        }
    }

    /// Unpair a device; false if it was not there. If it is here now it is told, which may take a moment.
    pub fn remove(&self, id: &str) -> bool {
        let was = self.shared.remove(id, true);
        self.shared.sync();
        was
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.stop();
        self.shared.state.hold().over = true;
        self.shared.changed.notify_all();
        let keeper = self.keeper.hold().take();
        if let Some(keeper) = keeper.filter(|k| k.thread().id() != thread::current().id()) {
            let _ = keeper.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clip::testing::{Desk, Ear};
    use crate::clip::{mount, wait_for};
    use crate::sock::Stop;
    use crate::util::{TempDir, base64};
    use std::sync::mpsc::{Receiver, channel};

    struct Rig {
        dir: TempDir,
        desk: Arc<Desk>,
        latest: Arc<Latest>,
        share: Arc<Share>,
        said: Receiver<String>,
    }

    /// Without a network: whoever wants to call knows the port.
    fn rig() -> Rig {
        let (dir, desk, latest, (say, said)) = (TempDir::new(), Arc::new(Desk::default()), Arc::new(Latest::default()), channel());
        let net = Network { port: 0, name: Box::new(|| "desk".into()), lan: Box::new(|| None) };
        let share = Share::with(&dir.path().join("linux"), desk.clone(), latest.clone(), &dir.path().join("mount"), Arc::new(Ear::new(say)), net);
        Rig { dir, desk, latest, share, said }
    }

    impl Rig {
        fn mac(&self, name: &str) -> Mac {
            let me = Identity::load(&self.dir.path().join(name)).unwrap();
            self.share.shared.known.add(&me.cert, name, "mac").unwrap();
            Mac { me: Arc::new(me), share: self.share.clone() }
        }

        fn copy(&self, content: Content) {
            let sel = self.desk.copy(content);
            self.share.local_change(&sel);
        }
    }

    #[derive(Clone)]
    struct Mac {
        me: Arc<Identity>,
        share: Arc<Share>,
    }

    impl Mac {
        fn call(&self, method: &str, target: &str, body: &[u8]) -> Result<(u16, Vec<u8>)> {
            let to = (Ipv4Addr::LOCALHOST, self.share.port()).into();
            let tls = Tls::connect(to, self.me.client_config(), Arc::new(Stop::default()), Duration::from_secs(5))?;
            let mut http = Http::new(tls);
            let head = format!("{method} {target} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len());
            http.conn.write(&[head.as_bytes(), body])?;
            let (status, body, _) = http.answer(Duration::from_secs(20), 1 << 30)?;
            Ok((status, body))
        }

        fn ask(&self, after: i64) -> Value {
            let (status, body) = self.call("GET", &format!("/wait?after={after}"), b"").unwrap();
            assert_eq!(status, 200);
            serde_json::from_slice(&body).unwrap()
        }

        fn seq(&self) -> i64 {
            self.ask(-1)["seq"].as_i64().unwrap()
        }

        fn copied(&self, msg: Value) -> u16 {
            self.call("POST", "/clip", msg.to_string().as_bytes()).unwrap().0
        }
    }

    fn text(id: &str, age: f64, text: &str) -> Value {
        json!({"id": id, "age": age, "types": {TEXT: text.len()}, "data": {TEXT: base64(text.as_bytes())}})
    }

    #[test]
    fn text_goes_both_ways_and_the_newest_stays() {
        let rig = rig();
        rig.share.stop(); // which is allowed
        rig.share.start();
        assert!(!rig.share.running(), "nobody may call, so nobody can");
        let mac = rig.mac("Studio");
        rig.share.start();
        let port = rig.share.port();
        rig.share.start();
        assert!(rig.share.running() && rig.share.port() == port, "a second start changes nothing");

        let seq = mac.seq();
        let asking = { let mac = mac.clone(); thread::spawn(move || mac.ask(seq)) };
        wait_for("the question", || rig.share.devices()[0].online);
        rig.copy(text_content("from here"));
        let news = asking.join().unwrap();
        assert_eq!((news["seq"].as_i64(), news["clip"]["data"][TEXT].as_str()), (Some(seq + 1), Some(&*base64(b"from here"))));

        // Older than what is here, whichever way that came
        assert_eq!(mac.copied(text("a", 60.0, "older")), 200);
        assert_eq!(rig.desk.text(), "from here");
        assert_eq!(mac.copied(text("b", 0.0, "from there")), 200);
        assert_eq!((rig.desk.text(), rig.said.try_recv()), ("from there".into(), Ok("text from Studio".into())));
        for bad in [json!({}), json!({"id": "../x"}), json!({"id": "y", "age": "?"}), json!({"id": "x", "data": {TEXT: "abc"}, "types": {TEXT: 1}}), json!([1])] {
            assert!(mac.copied(bad.clone()) == 400, "{bad}");
        }
        rig.latest.copied(now() + 5.0); // an iPhone's, say
        assert_eq!(mac.copied(text("c", 0.0, "too late")), 200);
        assert_eq!(rig.desk.text(), "from there");
    }

    #[test]
    fn what_was_copied_last_is_what_they_hear_of() {
        let rig = rig();
        let mac = rig.mac("Studio");
        rig.share.start();
        let seq = mac.seq();
        rig.copy(text_content("A"));
        assert_eq!(mac.ask(seq)["seq"], seq + 1);
        // Put there once more by some program: no news. A secret: nothing any more
        rig.copy(text_content("A"));
        assert_eq!(rig.share.shared.state.hold().seq, seq + 1);
        let mut secret = text_content("pw");
        mark_secret(&mut secret);
        rig.copy(secret);
        assert!(rig.share.shared.state.hold().fresh.is_none());
        // The user copied it again
        rig.copy(text_content("A"));
        assert_eq!(mac.ask(seq + 1)["clip"]["data"][TEXT], base64(b"A"));
        // Something else has come from elsewhere since: they do not get the older one
        rig.copy(text_content("B"));
        rig.latest.copied(now() + 1.0);
        let shared = rig.share.shared.clone();
        let asking = { let mac = mac.clone(); thread::spawn(move || mac.ask(seq + 2)) };
        wait_for("the question", || shared.state.hold().peers.values().any(|p| p.waiting > 0));
        thread::sleep(Duration::from_millis(100));
        assert!(!asking.is_finished());
        mac.ask(-1); // ends the one before
        assert_eq!(asking.join().unwrap(), json!({"seq": seq + 2, "wants": [], "bye": false}));
    }

    #[test]
    fn told_twice() {
        let rig = rig();
        let mac = rig.mac("Studio");
        rig.share.start();
        assert_eq!(mac.copied(text("a", 1.0, "one")), 200);
        // Our answer got lost, so it tells us again. This time it was faster on its way
        assert_eq!(mac.copied(text("a", 0.5, "one")), 200);
        assert_eq!((rig.desk.offers(), rig.said.try_iter().count()), (1, 1));
        // The desktop did not take it: then it is no repetition
        rig.desk.broken.store(true, Ordering::Release);
        assert_eq!(mac.copied(text("b", 0.3, "two")), 403);
        rig.desk.broken.store(false, Ordering::Release);
        assert_eq!(mac.copied(text("b", 0.2, "two")), 200);
        assert_eq!((rig.desk.offers(), rig.desk.text()), (2, "two".into()));
    }

    /// Files go with the folder that they are in, also when it is another that takes it away
    #[test]
    fn told_twice_of_files() {
        if !mount::available() {
            return eprintln!("no FUSE here: not tested");
        }
        let rig = rig();
        let mac = rig.mac("Studio");
        rig.share.start();
        let files = |age: f64| json!({"id": "a", "age": age, "files": [{"name": "film.mov", "size": 50_000_000}]});
        let (folder, broken) = (rig.dir.path().join("mount"), || !rig.share.shared.mount.hold().as_ref().is_some_and(|m| m.works()));
        let here = || folder.join("a/film.mov").exists();
        assert_eq!(mac.copied(files(1.0)), 200);
        assert_eq!(mac.copied(files(0.9)), 200);
        assert!(rig.desk.offers() == 1 && here());
        mount::unmount(&folder);
        wait_for("the end of the folder", broken);
        assert!(!here());
        assert_eq!(mac.copied(files(0.8)), 200);
        assert!(rig.desk.offers() == 2 && here());
        rig.share.stop();
        rig.share.start();
        assert!(!here());
        assert_eq!(mac.copied(files(0.7)), 200);
        assert!(rig.desk.offers() == 3 && here());
    }

    #[test]
    fn read_too_late() {
        let rig = rig();
        let mac = rig.mac("Studio");
        rig.share.start();
        let seq = mac.seq();
        // The program it was copied in takes its time, and something newer comes from the Mac meanwhile
        let slow = rig.desk.copy(text_content("mine"));
        assert_eq!(mac.copied(text("a", 0.0, "theirs")), 200);
        rig.share.local_change(&slow);
        // A clipboard manager puts that there once more: the Mac is not told of its own text
        rig.copy(text_content("theirs"));
        assert_eq!(mac.seq(), seq);
    }

    #[test]
    fn a_removed_device_hears_it_and_gets_nothing() {
        let rig = rig();
        let (gone, away, stays) = (rig.mac("gone"), rig.mac("away"), rig.mac("stays"));
        rig.share.start();
        let seq = stays.seq();
        let asking = { let mac = gone.clone(); thread::spawn(move || mac.ask(seq)) };
        wait_for("the question", || rig.share.devices()[0].online);
        // By another program, as `aurora-awdl clipboard unpair`
        Devices::new(&rig.dir.path().join("linux/devices.json")).remove(&gone.me.id).unwrap();
        rig.copy(text_content("not for it"));
        assert_eq!(asking.join().unwrap(), json!({"bye": true}));
        assert!(rig.share.remove(&away.me.id) && !rig.share.remove(&away.me.id));
        for mac in [&gone, &away] {
            assert_eq!(mac.call("GET", "/wait?after=0", b"").unwrap(), (401, b"not paired".to_vec()));
        }
        // Between two questions: it is waited for
        assert_eq!(stays.ask(seq)["seq"], seq + 1);
        let removing = { let (share, id) = (rig.share.clone(), stays.me.id.clone()); thread::spawn(move || share.remove(&id)) };
        wait_for("the removal", || rig.share.devices().is_empty());
        assert_eq!(stays.ask(seq + 1), json!({"bye": true}));
        assert!(removing.join().unwrap() && !rig.share.running());
    }

    #[test]
    fn what_is_pasted_is_asked_for_until_it_comes() {
        let rig = rig();
        let mac = rig.mac("Studio");
        rig.share.start();
        let seq = mac.seq();
        let blob: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7) as u8).collect();
        assert_eq!(mac.copied(json!({"id": "p", "age": 0, "types": {PNG: FETCH_NOW + 1}})), 200);
        assert_eq!(rig.said.try_recv(), Ok("picture from Studio".into()));
        let picture = rig.desk.get(PNG).unwrap();
        let paste = || { let picture = picture.clone(); thread::spawn(move || picture.get()) };
        let pasting = paste();
        let ticket = |mac: &Mac| {
            let ask = mac.ask(seq)["wants"][0].clone();
            assert_eq!((ask["kind"].as_str(), ask["type"].as_str(), ask["id"].as_str()), (Some("type"), Some(PNG), Some("p")));
            ask["ticket"].as_str().unwrap().to_string()
        };
        // The first one got lost on its way: there is another one, and that is good once
        let lost = ticket(&mac);
        let second = ticket(&mac);
        assert_ne!(lost, second);
        assert_eq!(mac.call("PUT", "/want/unknown", b"x").unwrap().0, 404);
        assert_eq!(mac.call("PUT", &format!("/want/{second}"), &blob).unwrap().0, 200);
        assert!(*pasting.join().unwrap().unwrap() == blob);
        assert_eq!(mac.call("PUT", &format!("/want/{lost}"), b"x").unwrap().0, 404);
        assert!(rig.share.shared.state.hold().peers[&mac.me.id].wants.is_empty());
        // A stop ends a paste at once
        assert_eq!(mac.copied(json!({"id": "q", "age": 0, "types": {PNG: FETCH_NOW + 1}})), 200);
        let picture = rig.desk.get(PNG).unwrap();
        let pasting = thread::spawn(move || picture.get());
        wait_for("the paste", || !rig.share.shared.state.hold().peers[&mac.me.id].wants.is_empty());
        let begun = Instant::now();
        rig.share.stop();
        assert!(pasting.join().unwrap().is_err() && begun.elapsed() < Duration::from_secs(3));
        assert!(!rig.share.running() && !rig.share.devices()[0].online);
    }

    #[test]
    fn a_window_to_pair_in() {
        let rig = rig();
        assert!(rig.share.open_pairing(Duration::from_secs(9)).is_err(), "it is off");
        rig.share.start();
        rig.share.open_pairing(Duration::from_secs(9)).unwrap();
        assert!(rig.share.running());
        assert_eq!(rig.share.shared.txt().get("name").map(String::as_str), Some("desk"));
        rig.share.close_pairing();
        assert!(!rig.share.running() && rig.share.shared.txt().len() == 1);
        assert_eq!(rig.said.recv_timeout(Duration::from_secs(5)), Ok("None ".into()));
        // It ends by itself, and that is told as well
        rig.share.open_pairing(Duration::from_millis(100)).unwrap();
        assert!(rig.said.recv_timeout(Duration::from_secs(5)).unwrap().starts_with("None "));
        wait_for("the end", || !rig.share.running());
    }

    #[test]
    fn two_of_one_name() {
        let mut used = HashSet::new();
        for (name, is) in [("a.txt", "a.txt"), ("a.txt", "a 2.txt"), ("a.txt", "a 3.txt"), ("b", "b"), ("b", "b 2"), (".c", ".c"), (".c", ".c 2")] {
            assert_eq!(unused(name, &used), is);
            used.insert(is.into());
        }
    }
}
