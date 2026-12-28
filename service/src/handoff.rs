// SPDX-License-Identifier: GPL-2.0-only
//! The clipboard and links between two computers of ours over AWDL, for those who know the same passphrase.
//! And what Apple devices nearby announce over Bluetooth about theirs, in words.
//!
//! The conversation, one JSON object a line, inside TLS:
//!
//! - sender: `{"nonce"}`
//! - receiver: `{"nonce", "proof"}`; the sender says nothing more to one that cannot prove itself
//! - sender: `{"payload", "proof"}`
//!
//! A proof covers both nonces, so that it is no use a second time, and the certificate this connection is
//! encrypted with, so that it is no use to somebody in the middle, whose certificate is another one.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac as _};
use rustls::ServerConfig;
use serde_json::{Value, json};
use sha2::Sha256;

use crate::ble::{Frame, Handoff, Nearby, NearbyInfo};
use crate::bluez;
use crate::cert::Cert;
use crate::link::{Interface, Link, Neighbors};
use crate::mdns::{self, Mdns, ServiceRecord};
use crate::serve::{self, Place, Places};
use crate::tls::{self, Got, Tls};
use crate::util::{Event, Lock, hex, sha256, token_hex, unhex, unix_time};
use crate::{Error, Result, dns, names, program};

const SERVICE: &str = "_aurora-handoff._tcp.local.";
/// Not 8774: there the shared clipboard waits for a Mac
pub const PORT: u16 = 8776;
const PROTOCOL: &str = "2";
const MAX_TEXT: usize = 1 << 20;
/// A character may take six bytes in JSON
const MAX_MESSAGE: usize = 6 * MAX_TEXT + 4096;
const MAX_LINE: usize = 4096;
const MAX_PEERS: usize = 32;
/// How long the other side may say nothing, and how long one line may take in all
const SILENCE: Duration = Duration::from_secs(5);
const LINE: Duration = Duration::from_secs(5);
const MESSAGE: Duration = Duration::from_secs(60);
/// A computer that has gone keeps us for this long
const CONNECT: Duration = Duration::from_secs(4);
const LOOK_EVERY: Duration = Duration::from_secs(1);

// ------------------------------------------------------------------------------------------- the proofs

type Key = [u8; 64];

/// Slow on purpose: a stranger can ask for a proof and then try passphrases against it.
fn key_of(passphrase: &str) -> Key {
    let mut key = [0; 64];
    let cost = scrypt::Params::new(14, 8, 1, key.len()).expect("they are in range");
    scrypt::scrypt(passphrase.as_bytes(), b"aurora-handoff-2", &cost, &mut key).expect("the length is right");
    key
}

/// Both nonces, the sender's first, and the certificate of the receiver
struct Talk<'a> {
    nonces: [&'a str; 2],
    cert: &'a [u8],
}

impl Talk<'_> {
    fn mac(&self, key: &Key, who: &str, payload: &[u8]) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any length will do");
        for part in [who.as_bytes(), self.nonces[0].as_bytes(), self.nonces[1].as_bytes(), &sha256(self.cert), payload] {
            mac.update(&(part.len() as u32).to_be_bytes());
            mac.update(part);
        }
        mac
    }

    fn proof(&self, key: &Key, who: &str, payload: &[u8]) -> String {
        hex(&self.mac(key, who, payload).finalize().into_bytes())
    }

    fn proves(&self, proof: &Value, key: &Key, who: &str, payload: &[u8]) -> bool {
        proof.as_str().and_then(unhex).is_some_and(|proof| self.mac(key, who, payload).verify_slice(&proof).is_ok())
    }
}

/// The one way to write a payload that both sides sign: sorted, without blanks, and in ASCII
fn signed_form(v: &Value, out: &mut String) {
    match v {
        Value::String(text) => signed_text(text, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                out.push_str(if i == 0 { "" } else { "," });
                signed_form(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                out.push_str(if i == 0 { "" } else { "," });
                signed_text(key, out);
                out.push(':');
                signed_form(&map[key], out);
            }
            out.push('}');
        }
        other => out.push_str(&other.to_string()),
    }
}

fn signed_text(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            ' '..='~' => out.push(c),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            _ => c.encode_utf16(&mut [0; 2]).iter().for_each(|unit| write!(out, "\\u{unit:04x}").expect("it is a String")),
        }
    }
    out.push('"');
}

fn signed(payload: &Value) -> Vec<u8> {
    let mut out = String::new();
    signed_form(payload, &mut out);
    out.into_bytes()
}

// ------------------------------------------------------------------------------------ lines over TLS

struct Lines {
    tls: Tls,
    held: Vec<u8>,
}

impl Lines {
    fn write(&mut self, v: &Value) -> Result<()> {
        Ok(self.tls.write(&[v.to_string().as_bytes(), b"\n"])?)
    }

    fn read(&mut self, limit: usize, within: Duration) -> Result<Value> {
        let end = Instant::now() + within;
        let mut seen = 0;
        let at = loop {
            if let Some(at) = self.held[seen..].iter().position(|b| *b == b'\n') {
                break seen + at;
            }
            seen = self.held.len();
            let left = end.saturating_duration_since(Instant::now());
            if seen > limit || left.is_zero() || self.tls.read(&mut self.held, Some(left.min(SILENCE))) != Got::Data {
                return Err(Error::bad("the message is cut off or too long"));
            }
        };
        let line: Vec<u8> = self.held.drain(..=at).collect();
        if at > limit || !simple(&line) {
            return Err(Error::bad("the message is too long"));
        }
        serde_json::from_slice(&line).ok().filter(Value::is_object).ok_or_else(|| Error::bad("not a message of ours"))
    }
}

/// Ours hold a handful of values. A stranger's could be millions of them, each many times as big here as
/// it is in the message.
fn simple(line: &[u8]) -> bool {
    let (mut inside, mut escaped, mut values) = (false, false, 0);
    for b in line {
        match b {
            _ if escaped => escaped = false,
            b'\\' if inside => escaped = true,
            b'"' => inside = !inside,
            b',' | b'[' | b'{' if !inside => values += 1,
            _ => {}
        }
    }
    values <= 64
}

// ------------------------------------------------------------------------------- the desktop's clipboard

/// The clipboard of the desktop we run in, as far as it is text
pub trait Clipboard: Send + Sync {
    /// None: there is none, or no text in it
    fn text(&self) -> Option<String>;
    fn set(&self, text: &str) -> bool;
}

/// KDE's own over the session bus, else that of any Wayland or X11 desktop with wl-clipboard or xclip
#[derive(Default)]
pub struct Desktop {
    bus: Mutex<Option<zbus::Connection>>,
}

const PATIENCE: Duration = Duration::from_secs(2);

impl Desktop {
    /// Ask for the text, or put one there
    fn klipper(&self, text: Option<&str>) -> Option<zbus::Message> {
        let (to, path, interface) = (Some("org.kde.klipper"), "/klipper", Some("org.kde.klipper.klipper"));
        let mut bus = self.bus.hold();
        if bus.is_none() {
            *bus = zbus::block_on(zbus::connection::Builder::session().method_timeout(PATIENCE).build()).ok();
        }
        let conn = bus.as_ref()?;
        let answer = zbus::block_on(async {
            match text {
                Some(text) => conn.call_method(to, path, interface, "setClipboardContents", &(text,)).await,
                None => conn.call_method(to, path, interface, "getClipboardContents", &()).await,
            }
        });
        if !matches!(answer, Ok(_) | Err(zbus::Error::MethodError(..))) {
            *bus = None; // the session has ended, or the like
        }
        answer.ok()
    }
}

impl Clipboard for Desktop {
    fn text(&self) -> Option<String> {
        if let Some(answer) = self.klipper(None) {
            return answer.body().deserialize().ok();
        }
        let ask = |line: &[&str]| {
            let (out, worked) = program::ask(Command::new(program::on_path(line[0])?).args(&line[1..]), PATIENCE).ok()?;
            String::from_utf8(out).ok().filter(|_| worked)
        };
        [(&["wl-paste", "--no-newline"][..], &["wl-paste", "--list-types"][..]),
         (&["xclip", "-o", "-selection", "clipboard"], &["xclip", "-o", "-selection", "clipboard", "-t", "TARGETS"])].iter()
            // What it was is asked afterwards: a password that came in between is not taken for a text
            .find_map(|(read, types)| Some((ask(read)?, ask(types)?)))
            .and_then(|(text, types)| (!secret(&types)).then_some(text))
    }

    fn set(&self, text: &str) -> bool {
        self.klipper(Some(text)).is_some()
            || [&["wl-copy"][..], &["xclip", "-i", "-selection", "clipboard"]].iter().any(|line| {
                program::on_path(line[0]).is_some_and(|p| program::tell(Command::new(p).args(&line[1..]), text.as_bytes(), PATIENCE).unwrap_or(false))
            })
    }
}

/// Did a password manager put it there? KDE's own clipboard does not give us those to begin with.
fn secret(types: &str) -> bool {
    types.lines().any(|t| t.trim() == "x-kde-passwordManagerHint")
}

/// In the browser. Only for the web: other addresses may start any program.
pub fn open_url(url: &str) -> bool {
    let Some(opener) = program::on_path("xdg-open").filter(|_| url.starts_with("http://") || url.starts_with("https://")) else { return false };
    let started = program::free(Command::new(opener).arg(url)).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
    started.is_ok_and(|mut child| thread::Builder::new().spawn(move || child.wait()).is_ok())
}

// ----------------------------------------------------------------------------------------- the service

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Clipboard,
    Url,
}

impl Kind {
    fn word(self) -> &'static str {
        match self {
            Kind::Clipboard => "clipboard",
            Kind::Url => "url",
        }
    }
}

pub struct Options<'a> {
    pub ifname: &'a str,
    /// What the other computers see
    pub name: &'a str,
    pub port: u16,
    pub passphrase: &'a str,
    /// Send what is copied here
    pub watch: bool,
}

/// Us, whatever the link is
struct Ours {
    name: String,
    key: Key,
    clipboard: Box<dyn Clipboard>,
    open: fn(&str) -> bool,
    /// The text that was on the clipboard last. Held while one is put there: what was there before must not
    /// be taken for a new one.
    last: Mutex<Option<[u8; 32]>>,
}

impl Ours {
    /// An empty passphrase is refused: anybody can announce this service, and would get what is copied.
    fn new(name: &str, passphrase: &str, clipboard: Box<dyn Clipboard>, open: fn(&str) -> bool) -> Result<Ours> {
        if passphrase.is_empty() {
            return Err(Error::bad("a passphrase is needed, the same on both computers"));
        }
        Ok(Ours { name: name.into(), key: key_of(passphrase), clipboard, open, last: Mutex::default() })
    }

    fn listen(self: &Arc<Self>, addr: SocketAddr) -> Result<serve::Server> {
        let (ours, cert) = (self.clone(), Cert::make(&self.name)?);
        let config = tls::server_config(&cert)?;
        let listener = serve::listen_near(addr, |_| {})?; // the others find it over mDNS
        serve::Server::start("handoff", listener, Places::new(8, 4), move |sock, place| ours.receive(sock, place, &config, &cert.chain[0]))
    }

    fn receive(&self, sock: TcpStream, place: &Place, config: &Arc<ServerConfig>, cert: &[u8]) -> Result<()> {
        let remote = &*place.remote;
        let mut lines = Lines { tls: Tls::accept(sock, config.clone(), place.stop.clone(), SILENCE)?, held: Vec::new() };
        let (hello, mine) = (lines.read(MAX_LINE, LINE)?, token_hex(16));
        let talk = Talk { nonces: [hello["nonce"].as_str().unwrap_or_default(), &mine], cert };
        lines.write(&json!({"nonce": mine, "proof": talk.proof(&self.key, "receiver", b"")}))?;
        let message = lines.read(MAX_MESSAGE, MESSAGE)?;
        let payload = &message["payload"];
        if !talk.proves(&message["proof"], &self.key, "sender", &signed(payload)) {
            log::warn!("A message from {remote} was rejected: it has another passphrase");
            return Ok(());
        }
        let word = |key: &str| payload[key].as_str().unwrap_or_default();
        self.take(word("kind"), word("text"), &names::shown(word("sender"), remote, names::MAX_NAME_CHARS));
        Ok(())
    }

    fn take(&self, kind: &str, text: &str, sender: &str) {
        let kind = [Kind::Clipboard, Kind::Url].into_iter().find(|k| k.word() == kind);
        let Some(kind) = kind.filter(|_| !text.is_empty()) else { return };
        match kind {
            Kind::Clipboard => log::info!("{sender} has copied a text ({} characters)", text.chars().count()),
            Kind::Url => log::info!("{sender} hands over a link: {}", names::shown(text, "none", 2000)),
        }
        {
            let mut last = self.last.hold();
            if self.clipboard.set(text) {
                *last = Some(sha256(text.as_bytes())); // it is not to go back
            } else {
                log::warn!("The clipboard of this desktop cannot be reached (KDE, wl-clipboard or xclip)");
            }
        }
        if kind == Kind::Url {
            (self.open)(text);
        }
    }

    /// What was copied here since the last time
    fn copied(&self) -> Option<String> {
        let mut last = self.last.hold();
        let text = self.clipboard.text().filter(|t| !t.is_empty())?;
        let new = Some(sha256(text.as_bytes()));
        let before = std::mem::replace(&mut *last, new);
        (before != new).then_some(text)
    }

    /// To all of these at once; how many have it now
    fn send(&self, to: &[SocketAddr], kind: Kind, text: &str) -> usize {
        if text.len() > MAX_TEXT {
            log::warn!("The text is too long to be sent: {} bytes", text.len());
            return 0;
        }
        let payload = json!({"sender": self.name, "kind": kind.word(), "text": text, "ts": unix_time() as u64});
        let payload = &payload;
        thread::scope(|all| {
            let each: Vec<_> = to.iter().map(|to| all.spawn(move || match self.tell(*to, payload) {
                Ok(()) => true,
                Err(e) => {
                    log::info!("Nothing sent to {to}: {e}");
                    false
                }
            })).collect();
            each.into_iter().filter_map(|t| t.join().ok()).filter(|sent| *sent).count()
        })
    }

    fn tell(&self, to: SocketAddr, payload: &Value) -> Result<()> {
        let tls = Tls::connect(to, tls::own_cert_config()?, Arc::default(), CONNECT)?;
        let cert = tls.peer_certificate().map(|c| c.to_vec()).unwrap_or_default();
        let (mut lines, mine) = (Lines { tls, held: Vec::new() }, token_hex(16));
        lines.write(&json!({"nonce": mine}))?;
        let answer = lines.read(MAX_LINE, LINE)?;
        let talk = Talk { nonces: [&mine, answer["nonce"].as_str().unwrap_or_default()], cert: &cert };
        if !talk.proves(&answer["proof"], &self.key, "receiver", b"") {
            return Err(Error::bad("it has another passphrase"));
        }
        lines.write(&json!({"payload": payload, "proof": talk.proof(&self.key, "sender", &signed(payload))}))
    }
}

/// Until it is dropped
pub struct Service {
    ours: Arc<Ours>,
    on: Interface,
    instance: String,
    end: Arc<Event>,
    watcher: Option<JoinHandle<()>>,
    mdns: Arc<Mdns>,
    _server: serve::Server,
}

impl Service {
    pub fn start(o: &Options) -> Result<Service> {
        let ours = Arc::new(Ours::new(o.name, o.passphrase, Box::new(Desktop::default()), open_url)?);
        let on = Link::new(o.ifname).ready()?;
        let server = ours.listen(SocketAddrV6::new(on.ipv6, o.port, 0, on.index).into())?;
        let mdns = Arc::new(Mdns::start(mdns::Core::new(&on.name, &[SERVICE], Duration::from_secs(5)), on.index, Arc::new(Neighbors::start(&on)))?);
        let instance = token_hex(6);
        mdns.publish(dns::Service {
            service_type: SERVICE.into(), instance: instance.clone(), host: format!("{}.local.", names::dns_label(o.name)), ipv6: on.ipv6, ipv4: None,
            port: server.port(), txt: [("name", o.name), ("auth", "1"), ("v", PROTOCOL)].map(|(k, v)| (k.into(), v.into())).into(), quic: None,
        })?;
        log::info!("Sharing texts and links on [{}%{}]:{} as {}", on.ipv6, on.name, server.port(), o.name);
        let mut service = Service { ours, on, instance, end: Arc::default(), watcher: None, mdns, _server: server };
        service.watcher = Some(service.watch(o.watch)?);
        Ok(service)
    }

    /// Asks who is there, and sends what is copied
    fn watch(&self, clipboard: bool) -> Result<JoinHandle<()>> {
        let (ours, mdns, end) = (self.ours.clone(), self.mdns.clone(), self.end.clone());
        let (instance, index) = (self.instance.clone(), self.on.index);
        Ok(thread::Builder::new().name("handoff-watch".into()).spawn(move || {
            if clipboard {
                ours.copied(); // what is there already stays here
            }
            for round in 0u64.. {
                if round % 2 == 0 {
                    mdns.ask(SERVICE);
                }
                if end.wait(LOOK_EVERY) {
                    return;
                }
                if clipboard && let Some(text) = ours.copied() {
                    let to = others(mdns.services(SERVICE), &instance, index);
                    let sent = ours.send(&to, Kind::Clipboard, &text);
                    if sent > 0 {
                        log::info!("The copied text ({} characters) is on {sent} other computers", text.chars().count());
                    }
                }
            }
        })?)
    }

    /// To all computers that are there now; how many have it
    pub fn send(&self, kind: Kind, text: &str) -> usize {
        self.ours.send(&others(self.mdns.services(SERVICE), &self.instance, self.on.index), kind, text)
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.end.set();
        if let Some(thread) = self.watcher.take() {
            let _ = thread.join();
        }
    }
}

/// The other computers of our kind, those heard last first
fn others(mut found: Vec<ServiceRecord>, instance: &str, index: u32) -> Vec<SocketAddr> {
    found.retain(|r| r.instance != instance && r.txt.get("v").is_some_and(|v| v == PROTOCOL));
    found.sort_by_key(|r| std::cmp::Reverse(r.last_seen));
    let address = |r: ServiceRecord| r.ipv6.map(|ip: Ipv6Addr| SocketAddrV6::new(ip, r.port, 0, index).into());
    found.into_iter().filter_map(address).take(MAX_PEERS).collect()
}

// ------------------------------------------------------------------------------- what others announce

const REPEATED: Duration = Duration::from_secs(3);

struct Heard<F> {
    tell: F,
    before: Mutex<HashMap<(u8, Vec<u8>), Instant>>,
}

impl<F: Fn(&Frame) + Send + Sync> Nearby for Heard<F> {
    fn frame(&self, frame: &Frame) {
        let now = Instant::now();
        let mut before = self.before.hold();
        let recent = |t: &Instant| now - *t < REPEATED;
        let key = (frame.kind, frame.body.clone());
        if before.get(&key).is_some_and(recent) {
            return;
        }
        if before.len() >= 512 {
            before.retain(|_, t| recent(t)); // every device nearby sends something new every few seconds
        }
        before.insert(key, now);
        drop(before);
        (self.tell)(frame);
    }
}

/// Listen to the Bluetooth frames of Apple devices nearby: each new one, and the same again after three seconds
pub fn scan(adapter: u16, tell: impl Fn(&Frame) + Send + Sync + 'static) -> Result<bluez::Listener> {
    bluez::Listener::start(adapter, true, Arc::new(Heard { tell, before: Mutex::default() }))
}

pub fn describe(frame: &Frame) -> String {
    if let Some(h) = Handoff::from(frame) {
        let what = if h.clipboard_ready { "clipboard-staged" } else { "activity" };
        return format!("{what} seq=0x{:04x} tag=0x{:02x}", h.sequence, h.tag);
    }
    if let Some(n) = NearbyInfo::from(frame) {
        return format!("activity=0x{:x} status=0x{:x} data=0x{:02x}", n.activity, n.status, n.data);
    }
    format!("{} bytes ({})", frame.body.len(), hex(&frame.body[..frame.body.len().min(8)]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, Sender, channel};

    struct Board {
        text: Mutex<String>,
        set: Mutex<Sender<String>>,
    }

    impl Clipboard for Arc<Board> {
        fn text(&self) -> Option<String> {
            Some(self.text.hold().clone())
        }

        fn set(&self, text: &str) -> bool {
            *self.text.hold() = text.into();
            self.set.hold().send(text.into()).is_ok()
        }
    }

    /// One of two computers, on the loopback interface
    struct Computer {
        ours: Arc<Ours>,
        board: Arc<Board>,
        got: Receiver<String>,
        server: serve::Server,
    }

    impl Computer {
        fn new(name: &str, passphrase: &str) -> Computer {
            let (set, got) = channel();
            let board = Arc::new(Board { text: Mutex::default(), set: Mutex::new(set) });
            let ours = Arc::new(Ours::new(name, passphrase, Box::new(board.clone()), |_| true).unwrap());
            let server = ours.listen("[::1]:0".parse().unwrap()).unwrap();
            Computer { ours, board, got, server }
        }

        fn address(&self) -> SocketAddr {
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, self.server.port(), 0, 0).into()
        }

        fn next(&self) -> Option<String> {
            self.got.recv_timeout(Duration::from_secs(5)).ok()
        }
    }

    #[test]
    fn as_the_python_version_signs() {
        let key = key_of("one two three");
        assert!(hex(&key).starts_with("f577ca587b2b2357ab02caffd3f42a82") && hex(&key).ends_with("76bba0a3503028c"));
        let talk = Talk { nonces: ["n1", "n2"], cert: b"cert" };
        let hello = "2efb9db36e9ba45ada1e9358511b11113090c56532c6111fd70b9fea22069126";
        assert_eq!(talk.proof(&key, "receiver", b""), hello);
        let payload = json!({"ts": 1_735_000_000, "text": "Grüße 🙂\n\t\r\u{8}\u{c}\"\\/\u{1}\u{7f}", "kind": "url", "sender": "é",
                             "x": [1, -2, true, null, {"b": 1, "a": ""}, []]});
        assert_eq!(String::from_utf8(signed(&payload)).unwrap(), concat!(
            r#"{"kind":"url","sender":"\u00e9","text":"Gr\u00fc\u00dfe \ud83d\ude42\n\t\r\b\f\"\\/\u0001\u007f","ts":1735000000,"#,
            r#""x":[1,-2,true,null,{"a":"","b":1},[]]}"#));
        assert_eq!(talk.proof(&key, "sender", &signed(&payload)), "901171b72e807918de7baebd9e76d8a5252543b573cbfefc7c27e404ffae0268");
        assert!(talk.proves(&hello.into(), &key, "receiver", b""));
        for wrong in [json!(hello), json!(&hello[2..]), json!(""), json!("é"), json!(null), json!(1)] {
            assert!(!talk.proves(&wrong, &key, "sender", b""));
        }
    }

    #[test]
    fn texts_and_links() {
        let (a, b) = (Computer::new("here", "one two three"), Computer::new("there", "one two three"));
        let text = format!("Grüße 🙂\n{}", "\u{1}".repeat(MAX_TEXT - 16));
        assert_eq!(a.ours.send(&[b.address()], Kind::Clipboard, &text), 1);
        assert_eq!(b.next().unwrap(), text);
        assert_eq!(a.ours.send(&[b.address(), a.address()], Kind::Url, "https://example.com"), 2);
        assert_eq!((b.next().unwrap(), a.next().unwrap()), ("https://example.com".into(), "https://example.com".into()));
        assert_eq!(a.ours.send(&[b.address()], Kind::Clipboard, &"x".repeat(MAX_TEXT + 1)), 0);
        assert_eq!(a.ours.send(&[], Kind::Clipboard, "x"), 0);
    }

    #[test]
    fn passwords_stay_here() {
        assert!(secret("text/plain\nx-kde-passwordManagerHint\nUTF8_STRING\n"));
        assert!(!secret("text/plain\nUTF8_STRING\n") && !secret(""));
    }

    #[test]
    fn a_port_that_is_taken() {
        let a = Computer::new("here", "p");
        let b = a.ours.listen(a.address()).unwrap();
        assert_ne!(b.port(), a.server.port());
    }

    #[test]
    fn what_came_does_not_go_back() {
        let (a, b) = (Computer::new("here", "p"), Computer::new("there", "p"));
        *b.board.text.hold() = "from before".into();
        assert_eq!(b.ours.copied().unwrap(), "from before");
        assert_eq!(b.ours.copied(), None);
        assert_eq!(a.ours.send(&[b.address()], Kind::Clipboard, "new"), 1);
        assert_eq!(b.next().unwrap(), "new");
        assert_eq!(b.ours.copied(), None);
        *b.board.text.hold() = String::new();
        assert_eq!(b.ours.copied(), None);
        *b.board.text.hold() = "from before".into();
        assert_eq!(b.ours.copied().unwrap(), "from before");
    }

    #[test]
    fn another_passphrase_gets_nothing() {
        assert!(Ours::new("here", "", Box::new(Desktop::default()), open_url).is_err());
        let (a, b) = (Computer::new("here", "one two three"), Computer::new("there", "one two four"));
        assert!(a.ours.tell(b.address(), &json!({"kind": "clipboard", "text": "secret"})).unwrap_err().to_string().contains("another passphrase"));
        drop(b.server);
        assert!(b.got.try_recv().is_err());
    }

    fn stranger(to: SocketAddr) -> Lines {
        Lines { tls: Tls::connect(to, tls::client_config().unwrap(), Arc::default(), CONNECT).unwrap(), held: Vec::new() }
    }

    #[test]
    fn a_stranger_cannot_send() {
        let b = Computer::new("there", "p");
        let body = json!({"kind": "url", "text": "https://bad.example", "sender": "friend"});
        for last in [json!({"payload": body}), json!({"payload": body, "proof": "0".repeat(64)}), json!({"payload": body, "proof": "é"}),
                     json!({"payload": 1}), json!([]), json!("x")] {
            let mut c = stranger(b.address());
            c.write(&json!({"nonce": "n"})).unwrap();
            assert!(c.read(MAX_LINE, LINE).unwrap()["proof"].is_string());
            c.write(&last).unwrap();
            assert_eq!(c.tls.read(&mut Vec::new(), Some(LINE)), Got::End);
        }
        // Too much, before we know who it is
        let mut c = stranger(b.address());
        let _ = c.tls.write(&[&[b'x'; 2 * MAX_LINE]]);
        assert_eq!(c.tls.read(&mut Vec::new(), Some(LINE)), Got::End);
        drop(b.server);
        assert!(b.got.try_recv().is_err());
        assert!(simple(br#"{"payload":{"text":"[[,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,\",,,,,,,,"},"proof":""}"#));
        assert!(!simple(format!("[{}0]", "0,".repeat(100)).as_bytes()));
    }

    /// Somebody in the middle hears a whole conversation: with b, over a certificate of their own.
    #[test]
    fn a_message_is_no_use_elsewhere() {
        let (a, b) = (Computer::new("here", "p"), Computer::new("there", "p"));
        let (to, config) = (b.address(), tls::server_config(&Cert::make("middle").unwrap()).unwrap());
        let (tell, heard) = channel();
        let tell = Mutex::new(tell);
        let door = serve::listen("[::1]:0".parse().unwrap(), |_| {}).unwrap();
        let middle = serve::Server::start("middle", door, Places::default(), move |sock, place| {
            let mut near = Lines { tls: Tls::accept(sock, config.clone(), place.stop.clone(), SILENCE)?, held: Vec::new() };
            let mut far = stranger(to);
            far.write(&near.read(MAX_LINE, LINE)?)?;
            near.write(&far.read(MAX_LINE, LINE)?)?;
            tell.hold().send(near.read(MAX_MESSAGE, LINE).is_ok()).unwrap();
            Ok(())
        }).unwrap();
        let there = SocketAddrV6::new(Ipv6Addr::LOCALHOST, middle.port(), 0, 0).into();
        assert_eq!(a.ours.send(&[there], Kind::Clipboard, "secret"), 0);
        assert!(!heard.recv_timeout(LINE).unwrap());
        assert!(b.got.try_recv().is_err());
    }

    #[test]
    fn who_is_there() {
        let now = Instant::now();
        let record = |instance: &str, port, version: &str, ago| ServiceRecord {
            service_type: SERVICE.into(), instance: instance.into(), full_name: instance.into(), host_name: "x.local.".into(), port,
            ipv6: Some(Ipv6Addr::LOCALHOST), ipv4: None, txt: [("v".into(), version.into())].into(), ifname: "lo".into(),
            last_seen: now - Duration::from_millis(ago),
        };
        let found = vec![record("old", 1, "2", 90), record("us", 2, "2", 0), record("new", 3, "2", 10), record("another", 4, "1", 0),
                         ServiceRecord { ipv6: None, ..record("nowhere", 5, "2", 0) }];
        let ports = |found| others(found, "us", 7).iter().map(SocketAddr::port).collect::<Vec<_>>();
        assert_eq!(ports(found), [3, 1]);
        assert_eq!(ports((0..100).map(|i| record(&i.to_string(), i, "2", i.into())).collect()).len(), MAX_PEERS);
    }

    #[test]
    fn frames_in_words() {
        let (tell, heard) = channel();
        let ear = Heard { tell: move |f: &Frame| tell.send(describe(f)).unwrap(), before: Mutex::default() };
        for (kind, body) in [(0x0c, &[8, 0x34, 0x12, 0xab, 1][..]), (0x0c, &[8, 0x34, 0x12, 0xab, 1]), (0x0c, &[0, 1, 0, 2]), (0x10, &[0x5b, 0x1c, 1]),
                             (0x09, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]), (0x0c, &[1])] {
            ear.frame(&Frame { kind, body: body.into() });
        }
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), ["clipboard-staged seq=0x1234 tag=0xab", "activity seq=0x0001 tag=0x02",
            "activity=0xb status=0x5 data=0x1c", "10 bytes (0001020304050607)", "1 bytes (01)"]);
    }
}
