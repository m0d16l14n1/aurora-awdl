// SPDX-License-Identifier: GPL-2.0-only AND MIT
//! One connection to one of the user's Apple devices: the handshake, who we are, then questions and answers.
//!
//! A device takes one connection from an identity and closes the older one when a second comes, so there is
//! never more than one to each.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use super::crypto::{self, Ephemeral, Key, TAG};
use super::identity::Identity;
use super::opack::{Value, dict, tlv8, tlv8_get};
use crate::names::{shown, shown_name};
use crate::sock::{self, Stop};
use crate::{Error, Result};

const FRAME_FIRST: u8 = 5;
const FRAME_VERIFY: u8 = 6;
const FRAME_SEALED: u8 = 8;
/// Before we know who it is
const MAX_HANDSHAKE: usize = 64 << 10;
const CONNECT_TIME: Duration = Duration::from_secs(5);
/// The one error of the handshake that another try does not cure: it does not know our keys
const UNKNOWN_TO_IT: u8 = 2;
const ANSWER_TIME: Duration = Duration::from_secs(6);
/// Any value is taken once our ID is known to the device
const ADVERTISED: [u8; 9] = [0xa1, 0x07, 0x2c, 0xb8, 0xbf, 0x1d, 0x98, 0x18, 0xac];

#[derive(Debug)]
pub enum Fault {
    /// It does not know us: another try is of no use
    Refused(String),
    /// `Stop` was called
    Stopped,
    Other(Error),
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Refused(why) => f.write_str(why),
            Fault::Stopped => f.write_str("stopped"),
            Fault::Other(e) => e.fmt(f),
        }
    }
}

impl From<Error> for Fault {
    fn from(e: Error) -> Self {
        Fault::Other(e)
    }
}

impl From<io::Error> for Fault {
    fn from(e: io::Error) -> Self {
        Fault::Other(e.into())
    }
}

/// One direction: its key, and how many messages went that way
struct Way {
    key: Key,
    count: u64,
}

impl Way {
    fn nonce(&self) -> [u8; 12] {
        let mut out = [0; 12];
        out[..8].copy_from_slice(&self.count.to_le_bytes());
        out
    }
}

struct Wire<'a> {
    sock: TcpStream,
    stop: &'a Stop,
    /// What was read and is not a whole frame yet
    held: Vec<u8>,
}

impl Drop for Wire<'_> {
    fn drop(&mut self) {
        // `Stop` has a second handle to the socket: without this the connection would stay, and the device
        // would not see us go
        self.stop.forget();
        let _ = self.sock.shutdown(std::net::Shutdown::Both);
    }
}

impl Wire<'_> {
    fn send(&mut self, kind: u8, body: &[u8]) -> Result<(), Fault> {
        let mut out = header(kind, body.len()).to_vec();
        out.extend_from_slice(body);
        self.sock.write_all(&out).map_err(|e| self.why(e))
    }

    fn why(&self, e: io::Error) -> Fault {
        if self.stop.is_set() { Fault::Stopped } else { e.into() }
    }

    fn receive(&mut self, until: Instant, most: usize) -> Result<(u8, Vec<u8>), Fault> {
        let late = || io::Error::new(io::ErrorKind::TimedOut, "no answer in time").into();
        loop {
            // Also where it keeps us busy with other things
            if Instant::now() >= until {
                return Err(late());
            }
            if let [kind, a, b, c, ..] = self.held[..] {
                let len = u32::from_be_bytes([0, a, b, c]) as usize;
                if len > most {
                    return Err(Error::bad("a message that is too long").into());
                }
                if self.held.len() >= 4 + len {
                    let rest = self.held.split_off(4 + len);
                    let mut body = std::mem::replace(&mut self.held, rest);
                    body.drain(..4);
                    return Ok((kind, body));
                }
            }
            let left = until.saturating_duration_since(Instant::now());
            if !sock::readable(&self.sock, Some(left), &|| self.stop.is_set()).map_err(|e| self.why(e))? {
                return Err(if self.stop.is_set() { Fault::Stopped } else { late() });
            }
            let mut piece = [0; 16 << 10];
            match self.sock.read(&mut piece) {
                Ok(0) => return Err(self.why(io::Error::new(io::ErrorKind::ConnectionReset, "the other device ended the connection"))),
                Ok(n) => self.held.extend_from_slice(&piece[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(self.why(e)),
            }
        }
    }
}

fn header(kind: u8, len: usize) -> [u8; 4] {
    let [_, a, b, c] = (len as u32).to_be_bytes();
    [kind, a, b, c]
}

fn named(what: &[u8; 8]) -> [u8; 12] {
    let mut out = [0; 12];
    out[4..].copy_from_slice(what);
    out
}

pub struct Session<'a> {
    wire: Wire<'a>,
    ours: Way,
    theirs: Way,
    question: u64,
    /// When it last answered
    pub answered: Instant,
    /// The name it gives itself
    pub peer_name: Option<String>,
    /// What it says is its ID; nothing proves that
    pub peer_id: Option<String>,
    /// It signed with a key that is in the identity files as one of the account's other devices
    pub proven: bool,
}

impl<'a> Session<'a> {
    pub fn open(to: SocketAddr, me: &Identity, name: &str, stop: &'a Stop) -> Result<Session<'a>, Fault> {
        let sock = sock::connect(to, CONNECT_TIME, stop).map_err(|e| if stop.is_set() { Fault::Stopped } else { e.into() })?;
        sock.set_write_timeout(Some(CONNECT_TIME))?;
        let mut wire = Wire { sock, stop, held: Vec::new() };
        let (secret, proven) = verify(&mut wire, me)?;
        let way = |info: &[u8]| Way { key: crypto::derive(&secret, b"", info), count: 0 };
        let mut session = Session {
            wire, ours: way(b"ClientEncrypt-main"), theirs: way(b"ServerEncrypt-main"), question: 0, answered: Instant::now(),
            peer_name: None, peer_id: None, proven,
        };
        // Who we are comes first: without it every request for the clipboard is refused
        session.ask("_systemInfo", dict([
            ("_bf", 0.into()), ("_cf", 512.into()), ("_clFl", 128.into()), ("_i", me.device_id().as_str().into()),
            ("_idsID", me.ids_id.as_str().into()), ("_pubID", "".into()), ("_sf", 256.into()), ("_sv", "715.2".into()),
            ("model", "MacBookAir6,2".into()), ("name", name.into()),
        ]))?;
        Ok(session)
    }

    fn ask(&mut self, what: &str, content: Value) -> Result<u64, Fault> {
        self.question += 1;
        let body = dict([("_i", what.into()), ("_t", 2.into()), ("_x", self.question.into()), ("_c", content)]).encode();
        let sealed = crypto::seal(&self.ours.key, self.ours.nonce(), &header(FRAME_SEALED, body.len() + TAG), &body);
        self.ours.count += 1;
        self.wire.send(FRAME_SEALED, &sealed)?;
        Ok(self.question)
    }

    /// Ask, and wait for the answer to this question. Whatever else it says meanwhile is no answer.
    pub fn request(&mut self, what: &str, content: Value) -> Result<Value, Fault> {
        let question = self.ask(what, content)?;
        let until = Instant::now() + ANSWER_TIME;
        loop {
            let (kind, body) = self.wire.receive(until, usize::MAX)?;
            if body.is_empty() {
                continue;
            }
            let plain = crypto::open(&self.theirs.key, self.theirs.nonce(), &header(kind, body.len()), body)?;
            self.theirs.count += 1;
            let Ok(message) = Value::decode(&plain) else { continue };
            let number = |key| message.get(key).and_then(Value::int);
            let content = message.get("_c");
            let said = |key| content.and_then(|c| c.get(key)?.str()).map(shown_name).filter(|n| !n.is_empty());
            if number("_t") == Some(3) && number("_x") == Some(question) {
                if let Some(why) = message.get("_em") {
                    let code = number("_ec").map(|c| format!(" ({c})")).unwrap_or_default();
                    return Err(Error::bad(format!("{what}: {}{code}", shown(why.str().unwrap_or_default(), "refused", 200))).into());
                }
                self.answered = Instant::now();
                return Ok(message);
            }
            // Who it is: the answer to the first thing we said
            if let Some(name) = said("name") {
                self.peer_name = Some(name);
            }
            self.peer_id = self.peer_id.take().or_else(|| said("_idsID")).or_else(|| said("_i"));
        }
    }

    /// What is on its clipboard, as the archive it comes in; none if there is nothing for us
    pub fn clipboard(&mut self) -> Result<Option<Vec<u8>>, Fault> {
        let answer = self.request("com.apple.handoff.payload-request", dict([
            ("rAdvPayload", ADVERTISED[..].into()), ("rClientCommand", "pbpaste2".into()), ("rIdentifier", "".into()),
        ]))?;
        Ok(answer.get("_c").and_then(|c| c.get("rActPayload")?.data()).filter(|d| !d.is_empty()).map(<[u8]>::to_vec))
    }
}

/// The handshake, which gives the secret of the connection. The other device learns that we hold the keys of the
/// account. We learn that about it only if its public key is in the identity files: whether it is comes along.
fn verify(wire: &mut Wire, me: &Identity) -> Result<(Vec<u8>, bool), Fault> {
    let until = Instant::now() + 2 * CONNECT_TIME;
    let pairing = |tlv: &[u8]| dict([("_pd", tlv.into())]).encode();
    let answer = |wire: &mut Wire| -> Result<Vec<u8>, Fault> {
        let (_, body) = wire.receive(until, MAX_HANDSHAKE)?;
        Ok(Value::decode(&body)?.get("_pd").and_then(Value::data).unwrap_or_default().to_vec())
    };
    let mine = Ephemeral::new()?;
    let public = mine.public.clone();
    // 0x19 says that we have the keys of the account: no other identifier is asked for then
    wire.send(FRAME_FIRST, &pairing(&tlv8(&[(0x03, &public), (0x06, &[1]), (0x19, &[1])])))?;
    let second = answer(wire)?;
    refusal(&second)?;
    let (Some(theirs), Some(proof)) = (tlv8_get(&second, 0x03), tlv8_get(&second, 0x05)) else {
        return Err(Error::bad("the other device does not take part in the handshake").into());
    };
    let secret = mine.agree(&theirs)?;
    let key = crypto::derive(&secret, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info");
    let Some(signature) = tlv8_get(&crypto::open(&key, named(b"PV-Msg02"), b"", proof)?, 0x0a) else {
        return Err(Error::bad("the other device did not sign").into());
    };
    // Each side signs both keys, its own one first
    let both = [&theirs[..], &public].concat();
    let proven = me.others.iter().any(|other| crypto::signed_by(other, &both, &signature));
    let signature = crypto::sign(&me.seed, &[&public[..], &theirs].concat())?;
    let sealed = crypto::seal(&key, named(b"PV-Msg03"), b"", &tlv8(&[(0x0a, &signature)]));
    wire.send(FRAME_VERIFY, &pairing(&tlv8(&[(0x06, &[3]), (0x05, &sealed)])))?;
    let last = answer(wire)?;
    refusal(&last)?;
    if !tlv8_get(&last, 0x06).is_some_and(|state| state.contains(&4)) {
        return Err(Error::bad("the other device broke off the handshake").into());
    }
    Ok((secret, proven))
}

/// Busy, or asked too often, are no reason never to try again
fn refusal(tlv: &[u8]) -> Result<(), Fault> {
    match tlv8_get(tlv, 0x07).map(|code| code.first().copied().unwrap_or(0)) {
        None => Ok(()),
        Some(UNKNOWN_TO_IT) => Err(Fault::Refused("the other device does not know this identity".into())),
        Some(code) => Err(Error::bad(format!("the other device refused the handshake ({code})")).into()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::companion::identity::{IDENTITY_FILE, IDS_FILE};
    use crate::sock::Stop;
    use crate::util::{Lock, TempDir, base64};
    use std::fs;
    use std::net::TcpListener;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    /// The key of the account that the identity files have
    const ACCOUNT: [u8; 32] = [7; 32];

    /// What a made-up device says
    #[derive(Clone, Default)]
    pub(crate) struct Says {
        pub name: String,
        pub id: String,
        /// The archive of its clipboard
        pub board: Option<Vec<u8>>,
        /// An error of the handshake
        pub no: Option<u8>,
        /// It hangs up at once, as one that has locked
        pub away: bool,
        /// It takes the connection, and says nothing any more
        pub silent: bool,
    }

    /// An Apple device, on the loopback
    pub(crate) struct Fake {
        seed: [u8; 32],
        pub at: SocketAddr,
        pub says: Mutex<Says>,
        /// Calls, questions for the clipboard, and connections that are open now
        pub calls: AtomicUsize,
        pub asked: AtomicUsize,
        pub open: AtomicUsize,
        /// The one connection that it keeps
        line: Mutex<Option<TcpStream>>,
        over: AtomicBool,
    }

    impl Fake {
        pub(crate) fn start(name: &str, board: Option<Vec<u8>>) -> Arc<Fake> {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let fake = Arc::new(Fake {
                seed: crate::util::random(), at: l.local_addr().unwrap(), says: Mutex::new(Says { name: name.into(), id: format!("{name}-ID"), board, ..Says::default() }),
                calls: AtomicUsize::new(0), asked: AtomicUsize::new(0), open: AtomicUsize::new(0),
                line: Mutex::default(), over: AtomicBool::new(false),
            });
            let on = fake.clone();
            thread::spawn(move || {
                for sock in l.incoming() {
                    if on.over.load(Ordering::Acquire) {
                        return;
                    }
                    let (fake, sock) = (on.clone(), sock.unwrap());
                    fake.calls.fetch_add(1, Ordering::AcqRel);
                    thread::spawn(move || {
                        let _ = fake.serve(sock);
                    });
                }
            });
            fake
        }

        pub(crate) fn end(&self) {
            self.over.store(true, Ordering::Release);
            let _ = TcpStream::connect(self.at);
            self.hang_up();
        }

        pub(crate) fn set(&self, change: impl FnOnce(&mut Says)) {
            change(&mut self.says.hold());
        }

        pub(crate) fn copy(&self, board: Vec<u8>) {
            self.set(|s| s.board = Some(board));
        }

        /// As an iPhone does when its screen is locked
        #[cfg(target_os = "linux")]
        pub(crate) fn lock(&self) {
            self.set(|s| s.away = true);
            self.hang_up();
        }

        #[cfg(target_os = "linux")]
        pub(crate) fn unlock(&self) {
            self.set(|s| s.away = false);
        }

        fn hang_up(&self) {
            if let Some(line) = self.line.hold().take() {
                let _ = line.shutdown(std::net::Shutdown::Both);
            }
        }

        pub(crate) fn count(&self, of: impl Fn(&Fake) -> &AtomicUsize) -> usize {
            of(self).load(Ordering::Acquire)
        }

        fn serve(&self, mut sock: TcpStream) -> Result<(), Fault> {
            let says = self.says.hold().clone();
            if says.away {
                return Ok(());
            }
            let Some((theirs, ours)) = self.greet(&mut sock, says.no)? else { return Ok(()) };
            if let Some(old) = self.line.hold().replace(sock.try_clone()?) {
                let _ = old.shutdown(std::net::Shutdown::Both); // one connection from each: the older one ends
            }
            self.open.fetch_add(1, Ordering::AcqRel);
            let done = self.answer(&mut sock, theirs, ours);
            self.open.fetch_sub(1, Ordering::AcqRel);
            let _ = sock.shutdown(std::net::Shutdown::Both);
            done
        }

        /// The other side of `verify`: the keys to read and to write with
        fn greet(&self, sock: &mut TcpStream, no: Option<u8>) -> Result<Option<(Way, Way)>, Fault> {
            let say = |sock: &mut TcpStream, kind, tlv: &[(u8, &[u8])]| put(sock, kind, &dict([("_pd", tlv8(tlv)[..].into())]).encode());
            let first = pairing(&take(sock)?.1);
            let theirs = tlv8_get(&first, 0x03).unwrap();
            let mine = Ephemeral::new()?;
            let public = mine.public.clone();
            let secret = mine.agree(&theirs)?;
            let key = crypto::derive(&secret, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info");
            let signature = crypto::sign(&self.seed, &[&public[..], &theirs].concat())?;
            let proof = crypto::seal(&key, named(b"PV-Msg02"), b"", &tlv8(&[(0x0a, &signature)]));
            say(sock, FRAME_FIRST, &[(0x03, &public), (0x05, &proof), (0x06, &[2])])?;
            let third = pairing(&take(sock)?.1);
            assert_eq!(tlv8_get(&third, 0x06).unwrap(), [3]);
            let proof = crypto::open(&key, named(b"PV-Msg03"), b"", tlv8_get(&third, 0x05).unwrap())?;
            let signature = tlv8_get(&proof, 0x0a).unwrap();
            assert!(crypto::signed_by(&crypto::public_of(&ACCOUNT), &[&theirs[..], &public].concat(), &signature), "not the account's key");
            if let Some(no) = no {
                say(sock, FRAME_VERIFY, &[(0x06, &[4]), (0x07, &[no])])?;
                return Ok(None);
            }
            say(sock, FRAME_VERIFY, &[(0x06, &[4])])?;
            let way = |info: &[u8]| Way { key: crypto::derive(&secret, b"", info), count: 0 };
            Ok(Some((way(b"ClientEncrypt-main"), way(b"ServerEncrypt-main"))))
        }

        fn answer(&self, sock: &mut TcpStream, mut theirs: Way, mut ours: Way) -> Result<(), Fault> {
            let mut say = |sock: &mut TcpStream, message: Value| {
                let body = message.encode();
                let sealed = crypto::seal(&ours.key, ours.nonce(), &header(FRAME_SEALED, body.len() + TAG), &body);
                ours.count += 1;
                put(sock, FRAME_SEALED, &sealed)
            };
            let mut known = false;
            loop {
                let (kind, body) = take(sock)?;
                let plain = crypto::open(&theirs.key, theirs.nonce(), &header(kind, body.len()), body)?;
                theirs.count += 1;
                let message = Value::decode(&plain)?;
                let question = message.get("_x").and_then(Value::int).unwrap();
                let says = self.says.hold().clone();
                if says.silent {
                    continue;
                }
                let content = match message.get("_i").and_then(Value::str).unwrap() {
                    "_systemInfo" => {
                        known = message.get("_c").and_then(|c| c.get("_idsID")?.str()) == Some("ACCOUNT-ID");
                        dict([("name", says.name.as_str().into()), ("_idsID", says.id.as_str().into())])
                    }
                    "com.apple.handoff.payload-request" if known => {
                        // Things that nobody asked for come in between
                        say(sock, dict([("_i", "_tiChange".into()), ("_t", 1.into()), ("_x", question.into()), ("_c", dict([]))]))?;
                        self.asked.fetch_add(1, Ordering::AcqRel);
                        match &says.board {
                            Some(board) => dict([("rActPayload", board[..].into())]),
                            None => dict([]),
                        }
                    }
                    what => {
                        say(sock, dict([("_t", 3.into()), ("_x", question.into()), ("_em", format!("No {what}").as_str().into()), ("_ec", 5.into())]))?;
                        continue;
                    }
                };
                say(sock, dict([("_t", 3.into()), ("_x", question.into()), ("_c", content)]))?;
            }
        }
    }

    fn take(sock: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
        let mut head = [0; 4];
        sock.read_exact(&mut head)?;
        let [kind, a, b, c] = head;
        let mut body = vec![0; u32::from_be_bytes([0, a, b, c]) as usize];
        sock.read_exact(&mut body)?;
        Ok((kind, body))
    }

    fn put(sock: &mut TcpStream, kind: u8, body: &[u8]) -> Result<(), Fault> {
        Ok(sock.write_all(&[&header(kind, body.len()), body].concat())?)
    }

    fn pairing(body: &[u8]) -> Vec<u8> {
        Value::decode(body).unwrap().get("_pd").and_then(Value::data).unwrap().to_vec()
    }

    /// What a user brings from their Mac. The keys of these devices are among it.
    pub(crate) fn identity_files(folder: &Path, others: &[&Fake]) {
        fs::create_dir_all(folder).unwrap();
        let public = crypto::public_of(&ACCOUNT);
        let mut entries = vec![dict([("edSK", ACCOUNT[..].into()), ("edPK", public[..].into()), ("dIRK", [1; 16][..].into())])];
        entries.extend(others.iter().map(|other| dict([("edPK", crypto::public_of(&other.seed)[..].into())])));
        let items: Vec<_> = entries.iter().map(|e| serde_json::json!({"data": base64(&e.encode())})).collect();
        fs::write(folder.join(IDENTITY_FILE), serde_json::json!(items).to_string()).unwrap();
        fs::write(folder.join(IDS_FILE), r#"{"idsDeviceID": "ACCOUNT-ID"}"#).unwrap();
    }

    fn me(others: &[&Fake]) -> Identity {
        let folder = TempDir::new();
        identity_files(folder.path(), others);
        Identity::load(folder.path()).unwrap()
    }

    fn end_of(fakes: &[&Fake]) {
        fakes.iter().for_each(|f| f.end());
    }

    #[test]
    fn who_it_is_and_its_clipboard() {
        let (mac, other) = (Fake::start("My\nMac", Some(b"archive".to_vec())), Fake::start("Other", None));
        let (me, stop) = (me(&[&mac]), Stop::default());
        let mut session = Session::open(mac.at, &me, "here", &stop).unwrap();
        assert_eq!(session.clipboard().unwrap().as_deref(), Some(&b"archive"[..]));
        assert_eq!((session.peer_name.as_deref(), session.peer_id.as_deref(), session.proven), (Some("My Mac"), Some("My Mac-ID"), true));
        mac.copy(b"more".to_vec());
        assert_eq!(session.clipboard().unwrap().as_deref(), Some(&b"more"[..]));
        let why = session.request("_other", dict([])).unwrap_err();
        assert_eq!(why.to_string(), "_other: No _other (5)");
        assert!(session.clipboard().unwrap().is_some(), "that was no reason to end it");
        drop(session);
        let end = Instant::now() + Duration::from_secs(5);
        while mac.count(|f| &f.open) > 0 {
            assert!(Instant::now() < end, "it is still connected");
            thread::sleep(Duration::from_millis(5));
        }

        // That one is not in the files, and has nothing to paste
        let mut session = Session::open(other.at, &me, "here", &stop).unwrap();
        assert_eq!((session.clipboard().unwrap(), session.proven), (None, false));
        end_of(&[&mac, &other]);
    }

    #[test]
    fn those_that_do_not_know_us() {
        let mac = Fake::start("Mac", None);
        let (me, stop) = (me(&[]), Stop::default());
        mac.set(|s| s.no = Some(UNKNOWN_TO_IT));
        assert!(matches!(Session::open(mac.at, &me, "here", &stop), Err(Fault::Refused(_))));
        mac.set(|s| s.no = Some(3)); // asked too often
        assert!(matches!(Session::open(mac.at, &me, "here", &stop), Err(Fault::Other(_))));
        mac.set(|s| s.away = true);
        assert!(matches!(Session::open(mac.at, &me, "here", &stop), Err(Fault::Other(_))));
        let mut stranger = me.clone();
        stranger.ids_id = "x".into();
        mac.set(|s| (s.no, s.away) = (None, false));
        let mut session = Session::open(mac.at, &stranger, "here", &stop).unwrap();
        assert!(matches!(session.clipboard(), Err(Fault::Other(_))));
        end_of(&[&mac]);
        // Something else altogether
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = l.local_addr().unwrap();
        let t = thread::spawn(move || {
            for answer in [&b"\x05\xff\xff\xff"[..], b"\x05\0\0\x01\0", b"\x05\0\0\x03abc", b"HTTP/1.1 400 Bad\r\n\r\n"] {
                let mut sock = l.accept().unwrap().0;
                take(&mut sock).unwrap();
                sock.write_all(answer).unwrap();
            }
        });
        for _ in 0..4 {
            assert!(matches!(Session::open(to, &me, "here", &stop), Err(Fault::Other(_))));
        }
        t.join().unwrap();
    }

    #[test]
    fn stopped_while_it_waits() {
        let mac = Fake::start("Mac", None);
        mac.set(|s| s.silent = true);
        let (me, stop) = (me(&[]), Arc::new(Stop::default()));
        let mut session = Session::open(mac.at, &me, "here", &stop).unwrap();
        let ending = stop.clone();
        let t = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            ending.now();
        });
        let began = Instant::now();
        assert!(matches!(session.clipboard(), Err(Fault::Stopped)));
        assert!(began.elapsed() < Duration::from_secs(3));
        t.join().unwrap();
        drop(session);
        assert!(matches!(Session::open(mac.at, &me, "here", &stop), Err(Fault::Stopped)));
        end_of(&[&mac]);
    }
}
