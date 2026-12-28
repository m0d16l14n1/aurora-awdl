// SPDX-License-Identifier: GPL-2.0-only
//! For the tests of transfers: a receiver that tells what happens to it, a sender, something to send, and a
//! client that sends any request over either wire.

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use awdl::archive::{Bundle, Extractor};
use awdl::cert::Cert;
use awdl::http::{self, Client, Host, Https, Link, Offer, Sender};
use awdl::plist::{Plist, dict};
use awdl::quic::{self, H3};
use awdl::sock::Stop;
use awdl::upload::{Cancel, Receiver, Started, UploadGrants};
use awdl::util::{TempDir, hex};
use awdl::{Error, Result};
use serde_json::{Value, json};

use crate::{http3, https};

/// Nothing here takes that long
pub const LONG: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Wire {
    Https,
    H3,
}

pub const BOTH: [Wire; 2] = [Wire::Https, Wire::H3];

pub fn here(port: u16) -> SocketAddrV6 {
    SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0)
}

/// Numbers that look random and are the same in every run
pub struct Dice(pub u64);

impl Dice {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out: Vec<u8> = (0..n.div_ceil(8)).flat_map(|_| self.next().to_le_bytes()).collect();
        out.truncate(n);
        out
    }

    /// In so many pieces, cut anywhere
    pub fn cut<'a>(&mut self, data: &'a [u8], pieces: usize) -> Vec<&'a [u8]> {
        let mut at: Vec<usize> = (1..pieces).map(|_| self.below(data.len() + 1)).collect();
        at.extend([0, data.len()]);
        at.sort();
        at.windows(2).map(|w| &data[w[0]..w[1]]).collect()
    }
}

/// For a test that looks at the memory of its program, which the others need too: true in a program of its own, where
/// it has to go on. Else that has been run and was content.
#[cfg(target_os = "linux")]
pub fn alone(test: &str) -> bool {
    const ALONE: &str = "AWDL_TEST_ALONE";
    if std::env::var_os(ALONE).is_some() {
        awdl::serve::give_memory_back();
        return true;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact", test, "--nocapture"]).env(ALONE, "1").output().unwrap();
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"), "{}", String::from_utf8_lossy(&out.stderr));
    false
}

/// The memory that this program has now
#[cfg(target_os = "linux")]
pub fn megabytes() -> usize {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    status.lines().find_map(|line| line.strip_prefix("VmRSS:")).unwrap().trim().strip_suffix(" kB").unwrap().parse::<usize>().unwrap() / 1024
}

// ------------------------------------------------------------------------------------------------ files

/// All that is in a folder, and what the files say
pub type Tree = BTreeMap<String, Option<Vec<u8>>>;

pub fn tree(top: &Path) -> Tree {
    fn walk(top: &Path, at: &Path, out: &mut Tree) {
        for entry in fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(top).unwrap().to_str().unwrap().replace('\\', "/");
            out.insert(name, path.is_file().then(|| fs::read(&path).unwrap()));
            if path.is_dir() {
                walk(top, &path, out);
            }
        }
    }
    let mut out = Tree::new();
    walk(top, top, &mut out);
    out
}

/// Some files and a folder to send, up to this size each
pub fn some_files(dice: &mut Dice, size: usize) -> (TempDir, Vec<PathBuf>) {
    let folder = TempDir::make().unwrap();
    let at = |name: &str| folder.path().join(name);
    let n = dice.below(size);
    fs::write(at("Фото 1.jpg"), dice.bytes(n)).unwrap();
    fs::write(at("текст.txt"), b"line\n".repeat(dice.below(size / 5))).unwrap();
    fs::create_dir_all(at("folder/sub")).unwrap();
    fs::write(at("folder/sub/empty"), "").unwrap();
    let paths = ["Фото 1.jpg", "folder", "текст.txt"].map(at).to_vec();
    (folder, paths)
}

/// One file that does not fit into what lies between two programs: the sender is not done before the receiver reads
pub fn big_file() -> (TempDir, Vec<PathBuf>) {
    let folder = TempDir::make().unwrap();
    let path = folder.path().join("big.bin");
    fs::write(&path, Dice(1).bytes(80 << 20)).unwrap();
    (folder, vec![path])
}

/// What is in the archive that our sender makes
pub fn unpacked(archive: &[u8]) -> Tree {
    let folder = TempDir::make().unwrap();
    let mut x = Extractor::new(folder.path(), "", u64::MAX, Default::default()).unwrap();
    assert!(x.feed(archive).unwrap(), "it is not whole");
    x.finish().unwrap();
    tree(folder.path())
}

/// An archive as macOS writes it
pub fn cpio(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, (name, data)) in files.iter().chain([&("TRAILER!!!", &[][..])]).enumerate() {
        let mode = if i < files.len() { 0o100644 } else { 0 };
        out.extend(format!("070707000000{:06o}{mode:06o}000000000000000001000000{:011o}{:06o}{:011o}{name}\0",
                           i + 1, 1_700_000_000, name.len() + 1, data.len()).bytes());
        out.extend(*data);
    }
    out
}

/// A request to send these: name and size
pub fn ask_for(files: &[(&str, u64)]) -> Vec<u8> {
    let files = files.iter().map(|(name, size)| {
        dict([("FileName", (*name).into()), ("FileBomPath", format!("./{name}").into()), ("FileSize", Plist::Int((*size).into())), ("FileIsDirectory", false.into())])
    });
    dict([("SenderComputerName", "Телефон".into()), ("SenderModelName", "iPhone18,1".into()), ("SenderID", "abc".into()),
          ("Files", Plist::Array(files.collect()))]).to_binary()
}

pub fn ask_for_link(url: &str) -> Vec<u8> {
    dict([("SenderComputerName", "Телефон".into()), ("Files", Plist::Array(vec![])), ("Items", Plist::Array(vec![url.into()]))]).to_binary()
}

// --------------------------------------------------------------------------------------------- the receiver

#[derive(Debug, PartialEq)]
pub enum Event {
    /// Sender, model, ID, ID of the transfer, files, links, picture, bytes
    Ask(Value),
    /// Nobody waits for the answer any more
    Gone,
    Started(u64),
    Files(Vec<String>),
    /// The error, if there was one
    Ended(Option<String>),
}

pub struct Demo {
    pub folder: TempDir,
    grants: UploadGrants,
    answer: Mutex<Option<bool>>,
    /// An upload waits at its beginning for as long as this is set
    held: (Mutex<bool>, Condvar),
    cancel: Mutex<Option<Cancel>>,
    events: mpsc::Sender<Event>,
}

impl Demo {
    fn say(&self, event: Event) {
        let _ = self.events.send(event);
    }

    pub fn answer(&self, answer: bool) {
        *self.answer.lock().unwrap() = Some(answer);
    }

    /// Stop the next upload when it begins, or let it go on
    pub fn hold(&self, on: bool) {
        *self.held.0.lock().unwrap() = on;
        self.held.1.notify_all();
    }

    pub fn cancel(&self) {
        self.cancel.lock().unwrap().as_ref().unwrap()();
    }
}

impl Receiver for Demo {
    fn dir(&self) -> PathBuf {
        self.folder.path().into()
    }

    fn grants(&self) -> &UploadGrants {
        &self.grants
    }

    fn started(&self, s: Started) {
        *self.cancel.lock().unwrap() = Some(s.cancel.clone());
        self.say(Event::Started(s.total));
        let held = self.held.0.lock().unwrap();
        drop(self.held.1.wait_timeout_while(held, LONG, |held| *held).unwrap());
    }

    fn received(&self, _: &str, files: &[PathBuf], _: &str) -> bool {
        let top = self.folder.path().canonicalize().unwrap();
        self.say(Event::Files(files.iter().map(|f| f.strip_prefix(&top).unwrap().to_str().unwrap().into()).collect()));
        true
    }

    fn ended(&self, _: &str, _: &str, ok: bool, error: &str) {
        self.say(Event::Ended((!ok).then(|| error.into())));
    }
}

impl Host for Demo {
    fn names(&self) -> (String, String) {
        ("Air Ж".into(), "Mac".into())
    }

    fn ask(&self, o: &mut Offer, gone: &mut dyn FnMut() -> bool) -> bool {
        self.say(Event::Ask(json!([o.sender, o.model, o.sender_id, o.transfer_id, o.files, o.items, hex(&o.icon), o.total])));
        let began = Instant::now();
        while began.elapsed() < LONG {
            if let Some(answer) = *self.answer.lock().unwrap() {
                return answer;
            }
            if gone() {
                self.say(Event::Gone);
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
        false
    }
}

enum Server {
    Https(http::Server),
    H3(quic::Server),
}

/// A receiver that is on, and what it tells
pub struct Side {
    pub host: Arc<Demo>,
    pub to: SocketAddrV6,
    server: Server,
    events: mpsc::Receiver<Event>,
}

impl Side {
    /// With an answer for whoever asks; None: later
    pub fn new(wire: Wire, answer: Option<bool>) -> Side {
        let (say, events) = mpsc::channel();
        let host = Arc::new(Demo {
            folder: TempDir::make().unwrap(), grants: UploadGrants::new(Duration::from_secs(30)), answer: Mutex::new(answer),
            held: Default::default(), cancel: Mutex::default(), events: say,
        });
        let cert = Cert::make("test").unwrap();
        let (server, port) = match wire {
            Wire::Https => {
                let server = http::Server::start(here(0), &cert, host.clone()).unwrap();
                let port = server.port();
                (Server::Https(server), port)
            }
            Wire::H3 => {
                let server = quic::Server::start(here(0), &cert, host.clone()).unwrap();
                let port = server.port();
                (Server::H3(server), port)
            }
        };
        Side { host, to: here(port), server, events }
    }

    pub fn next(&self) -> Event {
        self.events.recv_timeout(LONG).expect("nothing happens")
    }

    pub fn wait_for(&self, what: impl Fn(&Event) -> bool) -> Event {
        loop {
            let event = self.next();
            if what(&event) {
                return event;
            }
        }
    }

    pub fn wait_for_ask(&self) {
        self.wait_for(|e| matches!(e, Event::Ask(_)));
    }

    /// How the next upload to end ended
    pub fn end(&self) -> Option<String> {
        let Event::Ended(error) = self.wait_for(|e| matches!(e, Event::Ended(_))) else { unreachable!() };
        error
    }

    /// Nothing more was said
    pub fn quiet(&self) -> bool {
        matches!(self.events.recv_timeout(Duration::from_millis(100)), Err(RecvTimeoutError::Timeout))
    }

    pub fn tree(&self) -> Tree {
        tree(self.host.folder.path())
    }

    /// How long it took
    pub fn stop(&mut self) -> Duration {
        let began = Instant::now();
        match &mut self.server {
            Server::Https(server) => server.stop(),
            Server::H3(server) => server.stop(),
        }
        began.elapsed()
    }
}

// ----------------------------------------------------------------------------------------------- the sender

pub struct Sending {
    pub stop: Arc<Stop>,
    thread: JoinHandle<String>,
}

impl Sending {
    /// What came of it: "ok", why not, or what the other side said
    pub fn end(self) -> String {
        self.thread.join().unwrap()
    }
}

/// Our own sender, on a thread of its own
pub fn send(wire: Wire, to: SocketAddrV6, paths: &[PathBuf], timeout: Duration) -> Sending {
    fn run(link: impl Link, paths: &[PathBuf]) -> Result<()> {
        let files = Bundle::from_paths(paths)?;
        let mut client = Client { link, sender: Sender { name: "Phone".into(), model: "iPhone".into(), id: "0123456789ab".into() } };
        let (mut asked, mut last) = (0, 0);
        client.send_files(&files, &mut |_| asked += 1, &mut |done, total| {
            assert!(done >= last && total == files.total());
            last = done;
        })?;
        assert_eq!((asked, last), (1, files.total()));
        Ok(())
    }
    let paths = paths.to_vec();
    let started = |stop, work: Box<dyn FnOnce() -> Result<()> + Send>| {
        let thread = thread::spawn(|| match work() {
            Ok(()) => "ok".into(),
            Err(Error::Bad(text)) => text.to_string(),
            Err(Error::Cancelled) => "cancelled".into(),
            Err(Error::Declined) => "declined".into(),
            Err(Error::Io(e)) => format!("{:?}", e.kind()),
        });
        Sending { stop, thread }
    };
    match wire {
        Wire::Https => {
            let link = Https::new(to, timeout);
            started(link.stop(), Box::new(move || run(link, &paths)))
        }
        Wire::H3 => {
            let link = H3::new(to, timeout);
            started(link.stop(), Box::new(move || run(link, &paths)))
        }
    }
}

// ----------------------------------------------------------------------------------------------- any request

/// The status and the body
pub type Answer = (u16, Vec<u8>);

/// A connection to a receiver, to send what we like
pub enum Raw {
    Https(https::Peer),
    H3(http3::Peer),
}

impl Raw {
    pub fn new(wire: Wire, to: SocketAddrV6) -> Raw {
        Raw::try_new(wire, to).expect("a connection")
    }

    /// None: we were not let in
    pub fn try_new(wire: Wire, to: SocketAddrV6) -> Option<Raw> {
        match wire {
            Wire::Https => https::Peer::new(to).ok().map(Raw::Https),
            Wire::H3 => http3::Peer::new(to).map(Raw::H3),
        }
    }

    pub fn send(&mut self, path: &str, body: &[u8]) {
        match self {
            Raw::Https(peer) => peer.send(&https::request(path, body)),
            Raw::H3(peer) => peer.send(path, body),
        }
    }

    /// The answer to what we sent last. None: they hung up
    pub fn answer(&mut self) -> Option<Answer> {
        match self {
            Raw::Https(peer) => peer.answer(),
            Raw::H3(peer) => peer.answer(),
        }
    }

    pub fn ask(&mut self, path: &str, body: &[u8]) -> Option<Answer> {
        self.send(path, body);
        self.answer()
    }

    pub fn status(&mut self, path: &str, body: &[u8]) -> Option<u16> {
        self.ask(path, body).map(|(status, _)| status)
    }
}
