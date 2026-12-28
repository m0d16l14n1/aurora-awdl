// SPDX-License-Identifier: GPL-2.0-only
//! File sharing over HTTPS: `Server` takes files, `Client` over `Https` sends them. Three requests make a
//! transfer: /Discover (who are you), /Ask (may I, with the names of the files) and /Upload (the archive).

use std::io;
use std::net::{SocketAddrV6, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ServerConfig};
use serde_json::Value;

use crate::archive::{Bundle, Frames, MAX_EXTRACT};
use crate::cert::Cert;
use crate::names::{MAX_NAME_CHARS, shown};
use crate::plist::{Plist, dict};
use crate::serve::{self, Place, Places};
use crate::sock::{self, Stop};
use crate::tls::{self, Got, Tls};
use crate::upload::{Granted, Headers, IDLE_TIMEOUT, IncomingUpload, MAX_FIELDS, Receiver};
use crate::util::{Lock, brief};
use crate::{Error, Result};

pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// One read or write on an open connection
pub(crate) const STALL: Duration = Duration::from_secs(30);
/// How long a connection may sit there between requests. After /Ask a phone may first fetch the originals
/// from its cloud; after an upload nothing more is expected, though iPhones hold on to it.
const REQUEST_IDLE: Duration = Duration::from_secs(900);
/// Whoever connects has something to say
pub(crate) const FIRST_REQUEST: Duration = Duration::from_secs(30);
pub(crate) const AFTER_UPLOAD_IDLE: Duration = Duration::from_secs(30);
/// After answering an upload early, how long the end of its body may still take to arrive
const UPLOAD_TAIL: Duration = Duration::from_secs(5);
/// For the lists of /Discover and /Ask, which are kept in memory. The largest hold a preview picture and
/// the names of thousands of files: a few MB.
pub const MAX_META: u64 = 16 << 20;
/// For those of anything else: who the sender is, and no more
const MAX_SMALL: u64 = 64 << 10;
/// All of such a body has to come within this time
pub(crate) const BODY_TIME: Duration = Duration::from_secs(120);
/// All such bodies together, over HTTPS and HTTP/3, may take up this much,
const MAX_HELD: u64 = 64 << 20;
/// beside this much for every connection: for a usual /Ask there is always room
const OWN_ROOM: u64 = 256 << 10;
const MAX_LINE: usize = 8192;
const MAX_HEAD: usize = 64 << 10;

pub const MEDIA_CAPABILITIES: &[u8] = br#"{"Version":1,"Codecs":{"hvc1":{"Profiles":{"Main":{"MaxLevel":153}}}},"ContainerFormats":{"public.heic":{},"public.jpeg":{},"public.png":{}}}"#;

// ------------------------------------------------------------------------------- one connection, either end

/// A piece of a body, or why there is none
#[derive(Debug)]
pub enum Next<'a> {
    Data(&'a [u8]),
    /// The body is over
    End,
    /// The connection ended before it
    Eof,
    /// Nothing came within the time
    Idle,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Size,
    Data,
    /// The end of the line after a chunk
    Crlf,
    Trailer,
    Done,
}

pub(crate) enum Head {
    Lines(Vec<String>),
    Idle,
    End,
}

/// What a conversation goes over: TLS, or the socket itself
pub(crate) trait Conn {
    /// Append what comes next: at least one byte, unless it says otherwise
    fn read(&mut self, out: &mut Vec<u8>, timeout: Option<Duration>) -> Got;
    /// Send these pieces as one
    fn write(&mut self, parts: &[&[u8]]) -> io::Result<()>;
    /// It is over because the link broke off, not because the other side ended it
    fn lost(&self) -> bool {
        false
    }
}

impl Conn for Tls {
    fn lost(&self) -> bool {
        Tls::lost(self)
    }

    fn read(&mut self, out: &mut Vec<u8>, timeout: Option<Duration>) -> Got {
        Tls::read(self, out, timeout)
    }

    fn write(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        Tls::write(self, parts)
    }
}

/// Heads and bodies off a connection. What was read past one stays for the next.
pub(crate) struct Http<C> {
    pub conn: C,
    buf: Vec<u8>,
    at: usize,
    state: State,
    chunked: bool,
    left: u64,
    size: u64,
    limit: u64,
}

fn bad_request(text: impl Into<String>) -> Error {
    Error::bad(text)
}

impl<C: Conn> Http<C> {
    pub fn new(conn: C) -> Self {
        Http { conn, buf: Vec::new(), at: 0, state: State::Done, chunked: false, left: 0, size: 0, limit: 0 }
    }

    fn fill(&mut self, timeout: Option<Duration>) -> Got {
        if self.at == self.buf.len() {
            self.buf.clear();
        } else {
            self.buf.drain(..self.at);
        }
        self.at = 0;
        self.conn.read(&mut self.buf, timeout)
    }

    /// The connection is over, too early
    fn ended(&self, how: &str) -> Error {
        if self.conn.lost() {
            return tls::link_lost().into();
        }
        io::Error::new(io::ErrorKind::ConnectionReset, format!("the other device closed the connection {how}")).into()
    }

    /// The other side has gone. What it sends meanwhile is kept.
    fn hung_up(&mut self) -> bool {
        self.buf.len() - self.at < MAX_HEAD && self.fill(Some(Duration::ZERO)) == Got::End
    }

    /// Empty lines before a head are allowed
    fn skip_empty(&mut self) {
        while matches!(self.buf.get(self.at), Some(b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    /// Wait for the next head to begin.
    pub fn wait(&mut self, idle: Duration) -> Got {
        let end = Instant::now() + idle;
        loop {
            self.skip_empty();
            if self.at < self.buf.len() {
                return Got::Data;
            }
            match self.fill(Some(end.saturating_duration_since(Instant::now()))) {
                Got::Data => {}
                other => return other,
            }
        }
    }

    /// The lines of the next head, all of which has to come within this time
    pub fn head(&mut self, time: Duration) -> Result<Head> {
        let end = Instant::now() + time;
        loop {
            self.skip_empty();
            let new = &self.buf[self.at..];
            if let Some(end) = head_end(new) {
                // Beside the headers: the request itself, and the empty line
                if new[..end].iter().filter(|b| **b == b'\n').count() > MAX_FIELDS + 2 {
                    return Err(bad_request("too many headers"));
                }
                let text = String::from_utf8_lossy(&new[..end]);
                let lines = text.lines().map(|l| l.trim_end().to_string()).collect();
                self.at += end;
                return Ok(Head::Lines(lines));
            }
            if new.len() > MAX_HEAD {
                return Err(bad_request("endless headers"));
            }
            match self.fill(Some(end.saturating_duration_since(Instant::now()))) {
                Got::Data => {}
                Got::Idle => return Ok(Head::Idle),
                Got::End => return Ok(Head::End),
            }
        }
    }

    /// A body of this length follows, or a chunked one (None), and at most `limit` of it.
    fn expect(&mut self, length: Option<u64>, limit: u64) {
        (self.chunked, self.left, self.size, self.limit) = (length.is_none(), length.unwrap_or(0), 0, limit);
        self.state = if self.chunked { State::Size } else if self.left > 0 { State::Data } else { State::Done };
    }

    /// The body these headers announce
    pub fn expect_body(&mut self, headers: &Headers, limit: u64) -> Result<()> {
        let length = if chunked(headers) {
            None
        } else {
            let text = headers.text("Content-Length").trim();
            let n = if text.is_empty() { Some(0) } else { text.parse().ok() };
            Some(n.filter(|n| *n <= limit).ok_or_else(|| bad_request(format!("unacceptable Content-Length {text:?}")))?)
        };
        self.expect(length, limit);
        Ok(())
    }

    /// Take one line around the chunks; false if it has not all come yet.
    fn framing(&mut self) -> Result<bool> {
        let new = &self.buf[self.at..];
        let Some(end) = new.iter().take(MAX_LINE).position(|b| *b == b'\n') else {
            return if new.len() >= MAX_LINE { Err(bad_request("endless line in a chunked body")) } else { Ok(false) };
        };
        let line = new[..end].trim_ascii();
        match self.state {
            State::Crlf if line.is_empty() => self.state = State::Size,
            State::Crlf => return Err(bad_request("no line end after a chunk")),
            State::Trailer if line.is_empty() => self.state = State::Done,
            State::Trailer => {}
            _ => {
                let digits = line.split(|b| *b == b';').next().unwrap_or_default().trim_ascii();
                if !digits.is_empty() {
                    let size = std::str::from_utf8(digits).ok().filter(|d| d.len() <= 16 && d.bytes().all(|b| b.is_ascii_hexdigit()))
                        .and_then(|d| u64::from_str_radix(d, 16).ok()).ok_or_else(|| bad_request("bad chunk size"))?;
                    if self.size.saturating_add(size) > self.limit {
                        return Err(bad_request("chunked body too large"));
                    }
                    self.left = size;
                    self.state = if size > 0 { State::Data } else { State::Trailer };
                }
            }
        }
        self.at += end + 1;
        Ok(true)
    }

    /// The next piece of the body
    pub fn next(&mut self, timeout: Option<Duration>) -> Result<Next<'_>> {
        loop {
            if self.state == State::Done {
                return Ok(Next::End);
            } else if self.state == State::Data {
                let n = usize::try_from(self.left).unwrap_or(usize::MAX).min(self.buf.len() - self.at);
                if n > 0 {
                    let from = self.at;
                    self.at += n;
                    self.left -= n as u64;
                    self.size += n as u64;
                    if self.left == 0 {
                        self.state = if self.chunked { State::Crlf } else { State::Done };
                    }
                    return Ok(Next::Data(&self.buf[from..from + n]));
                }
            } else if self.framing()? {
                continue;
            }
            match self.fill(timeout) {
                Got::Data => {}
                Got::Idle => return Ok(Next::Idle),
                Got::End => return Ok(Next::Eof),
            }
        }
    }

    /// Read past what is left of the body; true once its end came.
    pub fn drain(&mut self, timeout: Duration) -> bool {
        let end = Instant::now() + timeout;
        loop {
            match self.next(Some(end.saturating_duration_since(Instant::now()))) {
                Ok(Next::Data(_)) if Instant::now() < end => {}
                Ok(Next::End) => return true,
                _ => return false,
            }
        }
    }

    /// All of the body, or none if it has not come by then. `open`: it goes on until the connection ends.
    fn body(&mut self, end: Instant, open: bool) -> Result<Option<Vec<u8>>> {
        let mut out = Vec::new();
        loop {
            match self.next(Some(end.saturating_duration_since(Instant::now())))? {
                Next::Data(piece) => out.extend_from_slice(piece),
                Next::End => return Ok(Some(out)),
                Next::Eof if open => return Ok(Some(out)),
                Next::Eof => return Err(self.ended(&format!("after {} bytes", out.len()))),
                Next::Idle => return Ok(None),
            }
        }
    }

    /// Is there nothing left to read of the body?
    pub fn body_over(&self) -> bool {
        self.state == State::Done
    }

    /// The answer to the request just sent, all of which has to come within this time: its status and body,
    /// and whether the connection can take another
    pub fn answer(&mut self, time: Duration, limit: u64) -> Result<(u16, Vec<u8>, bool)> {
        let end = Instant::now() + time;
        let late = || Err(io::Error::new(io::ErrorKind::TimedOut, format!("no answer within {} s", time.as_secs())).into());
        loop {
            let lines = match self.head(end.saturating_duration_since(Instant::now()))? {
                Head::Lines(lines) => lines,
                Head::Idle => return late(),
                Head::End => return Err(self.ended("without an answer")),
            };
            let Some((version, status)) = status_of(&lines[0]) else {
                return Err(bad_request("the other device gave an answer that is not HTTP"));
            };
            if (100..200).contains(&status) {
                if Instant::now() >= end {
                    return late();
                }
                continue;
            }
            let headers = headers(&lines[1..])?;
            let open = !chunked(&headers) && headers.get("Content-Length").is_none() && status != 204;
            if open {
                self.expect(Some(limit), limit);
            } else {
                self.expect_body(&headers, limit)?;
            }
            let Some(body) = self.body(end, open)? else { return late() };
            log::debug!("HTTP {status}, {} bytes, headers {:?}", body.len(), headers.0);
            return Ok((status, body, !open && stays_open(version, &headers)));
        }
    }
}

impl Http<Tls> {
    /// Send a piece of a body. False: the other side takes no more of it, and `answer` says why.
    fn send(&mut self, parts: &[&[u8]]) -> io::Result<bool> {
        self.buf.drain(..self.at);
        self.at = 0;
        let (conn, at) = (&mut self.conn, &mut self.at);
        conn.write_while(parts, &mut self.buf, &mut |heard| refused(heard, at))
    }
}

/// Is there a refusal in here? What only says "go on" is skipped; and whoever is content already
/// may still want the rest.
fn refused(heard: &[u8], at: &mut usize) -> bool {
    loop {
        while matches!(heard.get(*at), Some(b'\r' | b'\n')) {
            *at += 1;
        }
        let new = &heard[*at..];
        let Some(end) = head_end(new) else { return new.len() > MAX_HEAD };
        match status_of(String::from_utf8_lossy(&new[..end]).lines().next().unwrap_or_default()) {
            Some((_, 100..200)) => *at += end,
            Some((_, 200..300)) => return new.len() > MAX_HEAD,
            _ => return true,
        }
    }
}

pub(crate) fn timed_out(after: Duration) -> Error {
    io::Error::new(io::ErrorKind::TimedOut, format!("nothing came for {} s", after.as_secs())).into()
}

/// The version and the status in the first line of an answer
fn status_of(line: &str) -> Option<(&str, u16)> {
    let mut words = line.split_whitespace();
    let version = words.next().filter(|v| v.starts_with("HTTP/1."))?;
    Some((version, words.next()?.parse().ok()?))
}

/// Where the lines of a head end, the empty one included
fn head_end(data: &[u8]) -> Option<usize> {
    let mut line = 0;
    for (i, b) in data.iter().enumerate() {
        if *b == b'\n' {
            if i > 0 && data[line..i].trim_ascii_end().is_empty() {
                return Some(i + 1);
            }
            line = i + 1;
        }
    }
    None
}

pub(crate) fn chunked(headers: &Headers) -> bool {
    headers.text("Transfer-Encoding").to_ascii_lowercase().contains("chunked")
}

/// Of the lines from `Http::head`, which sees to it that there are not too many
pub(crate) fn headers(lines: &[String]) -> Result<Headers> {
    let mut out = Headers::default();
    for line in lines.iter().filter(|l| !l.is_empty()) {
        if line.starts_with([' ', '\t']) {
            // The old way to continue a long one on the next line
            let last = out.0.last_mut().ok_or_else(|| bad_request("unreadable headers"))?;
            last.1 = format!("{} {}", last.1, line.trim());
        } else {
            let (name, value) = line.split_once(':').ok_or_else(|| bad_request("unreadable headers"))?;
            out.add(name.trim_end(), value.trim());
        }
    }
    Ok(out)
}

/// Does the connection stay open after this message?
pub(crate) fn stays_open(version: &str, headers: &Headers) -> bool {
    let connection = headers.text("Connection").to_ascii_lowercase();
    if version == "HTTP/1.0" { connection.contains("keep-alive") } else { !connection.contains("close") }
}

// ------------------------------------------------------------------------------------------ taking files

/// What a sender asks for with /Ask. All of it is the sender's word.
#[derive(Clone, Debug, Default)]
pub struct Offer {
    pub sender: String,
    pub model: String,
    pub sender_id: String,
    pub transfer_id: String,
    pub files: Vec<Value>,
    /// Links and the like, which come with the request itself
    pub items: Vec<Value>,
    pub remote: String,
    /// The preview the sender attached: a JPEG or JPEG 2000 picture, or nothing
    pub icon: Vec<u8>,
    pub total: u64,
    /// The number of the grant, from a host that opened the door for the upload itself
    pub grant: Option<u64>,
}

/// Memory for the bodies of requests until they are answered
struct Budget {
    held: Mutex<u64>,
    max: u64,
}

static BUDGET: Budget = Budget { held: Mutex::new(0), max: MAX_HELD };

/// What one connection has of it
pub(crate) struct Room {
    of: &'static Budget,
    held: Mutex<u64>,
}

impl Default for Room {
    fn default() -> Self {
        Room { of: &BUDGET, held: Mutex::new(0) }
    }
}

impl Room {
    fn set(&self, size: impl FnOnce(u64) -> u64) -> Result<(), u16> {
        let (mut mine, mut all) = (self.held.hold(), self.of.held.hold());
        let new = size(*mine);
        let rest = *all - mine.saturating_sub(OWN_ROOM);
        let sum = rest + new.saturating_sub(OWN_ROOM);
        if new > *mine {
            if new > MAX_META {
                return Err(413);
            }
            if sum > *all && sum > self.of.max {
                return Err(503);
            }
        }
        (*mine, *all) = (new, sum);
        Ok(())
    }
}

/// The body of a request that is kept in memory
pub(crate) struct Body {
    room: Arc<Room>,
    limit: u64,
    pub data: Vec<u8>,
}

/// How long the body of a request for this may be
fn body_limit(path: &str) -> u64 {
    if path == "/Ask" { MAX_META } else { MAX_SMALL }
}

impl Body {
    pub fn new(room: &Arc<Room>, path: &str) -> Body {
        Body { room: room.clone(), limit: body_limit(path), data: Vec::new() }
    }

    /// Or else the status to refuse the request with
    pub fn add(&mut self, piece: &[u8]) -> Result<(), u16> {
        if (self.data.len() + piece.len()) as u64 > self.limit {
            return Err(413);
        }
        self.room.set(|held| held + piece.len() as u64)?;
        self.data.extend_from_slice(piece);
        Ok(())
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        let _ = self.room.set(|held| held - self.data.len() as u64);
    }
}

/// The receiver, as the servers see it (HTTPS and HTTP/3)
pub trait Host: Receiver {
    /// Our name and model
    fn names(&self) -> (String, String);
    /// A device talks to us from this address
    fn peer(&self, _remote: &str) {}
    /// Take these files? Runs on the request's own thread and may take its time. `gone` says that the
    /// sender has hung up and nobody waits for the answer any more.
    fn ask(&self, offer: &mut Offer, gone: &mut dyn FnMut() -> bool) -> bool;
}

/// The answer to /Discover and /Ask, whatever carried it: the status and what goes with it. What is granted
/// is `granted` from then on.
pub fn respond(host: &dyn Host, path: &str, body: &[u8], granted: &Granted, gone: &mut dyn FnMut() -> bool) -> (u16, Option<Plist>) {
    let remote = &*granted.place.remote;
    let ours = || {
        let (name, model) = host.names();
        [("ReceiverComputerName", name.into()), ("ReceiverModelName", model.into())]
    };
    match path {
        "/Discover" => {
            log::info!("Incoming /Discover from {remote}");
            let [name, model] = ours();
            (200, Some(dict([("ReceiverMediaCapabilities", Plist::Data(MEDIA_CAPABILITIES.into())), name, model])))
        }
        "/Ask" => {
            let mut offer = match read_ask(body, remote) {
                Ok(offer) => offer,
                Err(e) => {
                    log::warn!("Unreadable /Ask from {remote}: {e}");
                    return (400, None);
                }
            };
            if !host.ask(&mut offer, gone) {
                return (401, None);
            }
            // A yes to a link is not a yes to files
            if offer.grant.is_none() && (!offer.files.is_empty() || offer.items.is_empty()) {
                offer.grant = Some(host.grants().grant(remote, &offer.files, ""));
            }
            if let Some(number) = offer.grant {
                granted.add(number);
            }
            (200, Some(dict(ours())))
        }
        _ => (404, None),
    }
}

/// Longer than any name, path or ID that a real request has
const MAX_WORD: usize = 1024;
/// Links and texts that one request may bring
const MAX_ITEMS: usize = 1000;
/// A preview has some hundred kilobytes. All that wait for an answer have to fit into one message of the bus.
const MAX_ICON: usize = 1 << 20;

/// Files in a request: more than anybody shares in one go. Each takes memory until there is an answer.
pub const MAX_FILES: usize = 40_000;

/// Of a file in a request only what somebody asks for, as it is kept until there is an answer
fn asked_file(file: &Plist) -> Value {
    let kept = ["FileName", "FileType", "FileBomPath", "FileIsDirectory", "FileSize"].into_iter().filter_map(|key| {
        let value = match file.get(key)? {
            Plist::Text(t) => t[..t.floor_char_boundary(MAX_WORD)].into(),
            one @ (Plist::Bool(_) | Plist::Int(_)) => one.to_json(),
            _ => return None,
        };
        Some((key.to_string(), value))
    });
    Value::Object(kept.collect())
}

/// One request at a time is read: a small one can take a hundred times its size until that is done
static READING: Mutex<()> = Mutex::new(());

fn read_ask(body: &[u8], remote: &str) -> Result<Offer> {
    let _alone = READING.hold();
    let req = if body.is_empty() { dict([]) } else { Plist::read(body)? };
    let Plist::Dict(entries) = &req else { return Err(bad_request("not a dictionary")) };
    let word = |key: &str| match req.get(key) {
        Some(Plist::Text(t)) => t.clone(),
        Some(Plist::Int(n)) if *n != 0 => n.to_string(),
        _ => String::new(),
    };
    let name = |key: &str| shown(&word(key), "Unknown", MAX_NAME_CHARS);
    let id = |key: &str| Some(word(key)).filter(|id| id.len() <= MAX_WORD).unwrap_or_default();
    let files: Vec<&Plist> = req.get("Files").map_or(&[][..], Plist::array).iter().filter(|f| matches!(f, Plist::Dict(_))).collect();
    if files.len() > MAX_FILES {
        return Err(bad_request("too many files"));
    }
    let sizes = files.iter().filter_map(|f| if let Some(Plist::Int(n)) = f.get("FileSize") { Some((*n).max(0)) } else { None });
    let icon = [&req].into_iter().chain(files.iter().copied()).filter_map(|p| p.get("FileIcon")?.data()).find(|d| !d.is_empty() && d.len() <= MAX_ICON);
    let offer = Offer {
        sender: name("SenderComputerName"), model: name("SenderModelName"),
        sender_id: id("SenderID"), transfer_id: id("TransferID"), remote: remote.into(),
        total: sizes.fold(0u64, |sum, n| sum.saturating_add(u64::try_from(n).unwrap_or(u64::MAX))),
        icon: icon.map(<[u8]>::to_vec).unwrap_or_default(),
        files: files.iter().map(|f| asked_file(f)).collect(),
        items: req.get("Items").map_or(&[][..], Plist::array).iter().take(MAX_ITEMS).map(Plist::to_json).collect(),
        grant: None,
    };
    if log::log_enabled!(log::Level::Info) {
        let mut keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
        keys.sort();
        let first: Vec<String> = offer.files.iter().take(20).map(|f| brief(format_args!("{f}"), 400)).collect();
        log::info!("Ask keys {}; {} file(s), the first ones [{}]; ConvertMediaFormats {}", brief(format_args!("{keys:?}"), 1000),
                   offer.files.len(), first.join(","), brief(format_args!("{:?}", req.get("ConvertMediaFormats")), 100));
    }
    Ok(offer)
}

pub(crate) fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        200 => "OK",
        204 => "No Content",
        206 => "Partial Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Content Too Large",
        416 => "Range Not Satisfiable",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Error",
    }
}

/// 507 for a full disk, else 400
pub fn failure_status(e: &Error) -> u16 {
    if matches!(e, Error::Io(e) if matches!(e.kind(), io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded)) { 507 } else { 400 }
}

pub struct Server(serve::Server);

impl Server {
    pub fn start(addr: SocketAddrV6, cert: &Cert, host: Arc<dyn Host>) -> Result<Server> {
        let listener = serve::listen(addr.into(), |sock| {
            #[cfg(target_os = "linux")]
            let _ = sock.set_freebind_v6(true);
            sock::tune(sock);
        })?;
        let config = tls::server_config(cert)?;
        Ok(Server(serve::Server::start("awdl-https", listener, Places::default(), move |sock, place| connection(&host, &config, sock, place))?))
    }

    pub fn port(&self) -> u16 {
        self.0.port()
    }

    /// Stop taking connections and end those that are open. A phone keeps one for minutes, and would go on
    /// talking to a receiver that is off.
    pub fn stop(&mut self) {
        self.0.stop();
    }
}

fn connection(host: &Arc<dyn Host>, config: &Arc<ServerConfig>, sock: TcpStream, place: &Arc<Place>) -> Result<()> {
    let remote = &*place.remote;
    let mut tls = Tls::accept(sock, config.clone(), place.stop.clone(), HANDSHAKE_TIMEOUT)?;
    tls.set_write_timeout(STALL);
    let mut c = Conversation { host, http: Http::new(tls), remote, granted: Granted::new(host.clone(), place.clone()), room: Arc::default(), keep: true };
    let mut idle = FIRST_REQUEST;
    while c.keep && c.http.wait(idle) == Got::Data {
        place.heard();
        let Head::Lines(lines) = c.http.head(STALL)? else { break };
        match c.request(&lines) {
            Ok(next) => idle = next,
            Err(e) => {
                log::warn!("A request from {remote}: {e}");
                c.answer(400, None, true);
                c.http.drain(Duration::from_secs(1)); // closing with unread bytes would reset our answer away
            }
        }
    }
    Ok(())
}

struct Conversation<'a> {
    host: &'a Arc<dyn Host>,
    http: Http<Tls>,
    remote: &'a str,
    granted: Granted,
    room: Arc<Room>,
    /// The connection stays open for another request
    keep: bool,
}

impl Conversation<'_> {
    /// Send the answer. False if the peer is not there to take it: that is never an error of the request
    /// itself, which may have worked.
    fn answer(&mut self, status: u16, payload: Option<&Plist>, close: bool) -> bool {
        let body = payload.map(Plist::to_binary);
        let head = format!(
            "HTTP/1.1 {status} {}\r\n{}Content-Length: {}\r\n{}\r\n", reason(status),
            if body.is_some() { "Content-Type: application/octet-stream\r\n" } else { "" },
            body.as_ref().map_or(0, Vec::len), if close { "Connection: close\r\n" } else { "" },
        );
        self.keep &= !close;
        match self.http.conn.write(&[head.as_bytes(), &body.unwrap_or_default()]) {
            Ok(()) => true,
            Err(e) => {
                self.keep = false;
                log::info!("{} did not take our answer ({status}): {e}", self.remote);
                false
            }
        }
    }

    /// Handle one request; how long the connection may then wait for the next. An error is one of the
    /// request, which has not been answered.
    fn request(&mut self, lines: &[String]) -> Result<Duration> {
        let mut first = lines.first().map_or("", String::as_str).split_whitespace();
        let (Some(method), Some(path), Some(version), None) = (first.next(), first.next(), first.next(), first.next()) else {
            return Err(bad_request("not an HTTP request"));
        };
        if !version.starts_with("HTTP/1.") {
            return Err(bad_request("not HTTP/1"));
        }
        let headers = headers(&lines[1..])?;
        self.keep = stays_open(version, &headers);
        if method != "POST" {
            self.answer(501, None, true);
            return Ok(REQUEST_IDLE);
        }
        if headers.text("Expect").eq_ignore_ascii_case("100-continue") {
            self.http.conn.write(&[b"HTTP/1.1 100 Continue\r\n\r\n"])?;
        }
        self.host.peer(self.remote);
        if path == "/Upload" {
            return self.upload(headers);
        }
        self.http.expect_body(&headers, body_limit(path))?;
        let mut body = Body::new(&self.room, path);
        if let Err(status) = self.fill(&mut body)? {
            log::warn!("{path} from {} refused: {} bytes of it, and no room for more", self.remote, body.data.len());
            drop(body);
            self.refuse(status);
            return Ok(REQUEST_IDLE);
        }
        let (http, busy) = (&mut self.http, self.granted.place.busy());
        let (status, payload) = respond(&**self.host, path, &body.data, &self.granted, &mut || http.hung_up());
        drop(busy); // a stranger may never take the answer
        self.answer(status, payload.as_ref(), false);
        Ok(REQUEST_IDLE)
    }

    /// Read all of it, or the status to refuse the request with
    fn fill(&mut self, body: &mut Body) -> Result<Result<(), u16>> {
        let end = Instant::now() + BODY_TIME;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.http.next(Some(STALL.min(left)))? {
                Next::End => return Ok(Ok(())),
                Next::Data(_) if left.is_zero() => return Err(timed_out(BODY_TIME)),
                Next::Data(piece) => {
                    if let Err(status) = body.add(piece) {
                        return Ok(Err(status));
                    }
                }
                Next::Eof => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                Next::Idle => return Err(timed_out(STALL.min(left))),
            }
        }
    }

    /// Straight to the disk, and answered as soon as the archive is whole
    fn upload(&mut self, headers: Headers) -> Result<Duration> {
        let remote = self.remote;
        self.http.expect_body(&headers, MAX_EXTRACT)?;
        if self.http.body_over() {
            log::info!("Upload: 0 bytes (no body) from {remote}");
            self.answer(200, None, false);
            return Ok(REQUEST_IDLE);
        }
        let host = self.host;
        let Some(grant) = self.granted.take() else {
            log::warn!("Upload from {remote} refused: it has no accepted request");
            self.refuse(401);
            return Ok(REQUEST_IDLE);
        };
        let (stop, _busy) = (self.granted.place.stop.clone(), self.granted.place.busy());
        let to: Arc<dyn Receiver> = host.clone();
        let mut up = match IncomingUpload::new(to, remote, headers, Some(grant.clone()), "", Arc::new(move || stop.now())) {
            Ok(up) => up,
            Err(e) => {
                log::warn!("Upload from {remote}: no place for it: {e}");
                host.grants().put_back(remote, grant);
                self.refuse(if matches!(e, Error::Io(_)) { 507 } else { 400 });
                return Ok(REQUEST_IDLE);
            }
        };
        if let Err(e) = self.take(&mut up) {
            up.failed(&e);
            self.refuse(failure_status(&e));
            return Ok(REQUEST_IDLE);
        }
        // The sender does not wait for the files to be moved to Downloads, nor for the end of its own body
        // (some hold it back until they are answered).
        let mut ended = self.http.drain(Duration::ZERO);
        self.answer(200, None, false);
        up.deliver(if ended { "its end" } else { "the complete archive" });
        if !ended && self.keep {
            let began = Instant::now();
            ended = self.http.drain(UPLOAD_TAIL);
            log::info!("Upload body {} {:.1} s after the answer", if ended { "ended" } else { "still open (closing the connection)" },
                       began.elapsed().as_secs_f64());
            self.keep = ended;
        }
        Ok(AFTER_UPLOAD_IDLE)
    }

    fn refuse(&mut self, status: u16) {
        if self.answer(status, None, true) {
            self.http.drain(Duration::from_secs(1)); // closing with unread bytes would reset our answer away
        }
    }

    fn take(&mut self, up: &mut IncomingUpload) -> Result<()> {
        let mut heard = Instant::now();
        loop {
            match self.http.next(Some(Duration::from_secs(1)))? {
                Next::Data(piece) => {
                    heard = Instant::now();
                    if up.feed(piece)? {
                        return Ok(());
                    }
                }
                Next::End => return up.finish(), // an error unless the archive is whole
                Next::Eof => return up.finish().map_err(|e| match e {
                    e if matches!(e, Error::Cancelled) || !self.http.conn.lost() => e,
                    _ => tls::link_lost().into(),
                }),
                Next::Idle => {
                    up.check_cancelled()?;
                    if heard.elapsed() > IDLE_TIMEOUT {
                        return Err(timed_out(IDLE_TIMEOUT));
                    }
                }
            }
        }
    }
}

// ----------------------------------------------------------------------------------------- sending files

/// The way to a receiver: HTTPS or HTTP/3
pub trait Link {
    /// One request that fits in memory. Never sent twice once the other side may have seen it.
    fn post(&mut self, path: &str, content_type: &str, body: &[u8], timeout: Duration) -> Result<(u16, Vec<u8>)>;
    /// The archive. `sent` hears how many bytes of the files are on their way; `stall` is how long nothing
    /// may move. Returns the status and the size on the wire.
    fn upload(&mut self, headers: &[(&str, &str)], frames: &mut Frames, sent: &mut dyn FnMut(usize), stall: Duration) -> Result<(u16, u64)>;
    /// The next request goes over a new connection
    fn close(&mut self);
    fn timeout(&self) -> Duration;
}

/// Who we are to the receiver
#[derive(Clone, Debug)]
pub struct Sender {
    pub name: String,
    pub model: String,
    pub id: String,
}

pub struct Client<L: Link> {
    pub link: L,
    pub sender: Sender,
}

const BINARY: &str = "application/octet-stream";

impl<L: Link> Client<L> {
    /// What the receiver says about itself
    pub fn discover(&mut self) -> Result<Plist> {
        let timeout = self.link.timeout();
        let answer = self.link.post("/Discover", BINARY, &dict([]).to_binary(), timeout);
        // An iPhone shows no prompt for an /Ask on the connection of the /Discover; on a new one it does.
        self.link.close();
        match answer? {
            (200, data) if data.is_empty() => Ok(dict([])),
            (200, data) => Plist::read(&data),
            (status, _) => Err(Error::bad(format!("/Discover failed with HTTP {status}"))),
        }
    }

    /// May we send these? The answer comes once the person at the other end has decided.
    pub fn ask(&mut self, files: &Bundle) -> Result<bool> {
        // No FileSize or TransferID: an iPhone drops the connection at an /Ask that has them
        let files = files.tops().map(|top| {
            dict([("FileBomPath", format!("./{}", top.name).into()), ("FileName", top.name.into()), ("FileType", top.uti.into()),
                  ("FileIsDirectory", top.dir.into()), ("ConvertMediaFormats", false.into())])
        });
        let req = dict([
            ("SenderID", self.sender.id.as_str().into()), ("SenderComputerName", self.sender.name.as_str().into()),
            ("SenderModelName", self.sender.model.as_str().into()), ("BundleID", "com.apple.finder".into()),
            ("Files", Plist::Array(files.collect())), ("Items", Plist::Array(vec![])),
        ]);
        let timeout = self.link.timeout().max(Duration::from_secs(180));
        let (status, _) = self.link.post("/Ask", BINARY, &req.to_binary(), timeout)?;
        log::info!("/Ask: HTTP {status}");
        Ok(status == 200)
    }

    /// Pack the files and send them. `progress(done, total)` counts bytes of the files, not of what they
    /// were packed to.
    pub fn upload(&mut self, files: &Bundle, progress: &mut dyn FnMut(u64, u64)) -> Result<()> {
        let (total, began, mut done) = (files.total(), Instant::now(), 0);
        let mut sent = |n: usize| {
            done += n as u64;
            progress(done.min(total), total);
        };
        let size = total.to_string();
        let headers = [("User-Agent", "AirDrop/1.0"), ("TotalBytes", &size), ("Content-Type", "application/x-dvzip"), ("Connection", "keep-alive")];
        let stall = self.link.timeout().max(Duration::from_secs(300));
        let (status, wire) = self.link.upload(&headers, &mut Frames::new(files), &mut sent, stall)?;
        let took = began.elapsed().as_secs_f64().max(1e-3);
        log::info!("/Upload ({total} bytes of files as {wire}): HTTP {status} after {took:.1} s ({:.1} MB/s)", total as f64 / took / 1e6);
        match status {
            200 => Ok(()),
            507 => Err(Error::bad("The other device has not enough free space")),
            _ => Err(Error::bad(format!("/Upload failed with HTTP {status}"))),
        }
    }

    /// The whole transfer. `asking` is called before the /Ask: from then on the receiver shows its prompt.
    pub fn send_files(&mut self, files: &Bundle, asking: &mut dyn FnMut(&Plist), progress: &mut dyn FnMut(u64, u64)) -> Result<Plist> {
        let result = (|| {
            let info = self.discover()?;
            log::info!("/Discover: {}", info.to_json());
            asking(&info);
            if !self.ask(files)? {
                return Err(Error::Declined);
            }
            self.upload(files, progress)?;
            Ok(info)
        })();
        self.link.close();
        result
    }
}

/// The way to a receiver over HTTPS, on a connection that is kept between requests
pub struct Https {
    to: SocketAddrV6,
    timeout: Duration,
    stop: Arc<Stop>,
    http: Option<Http<Tls>>,
}

impl Https {
    pub fn new(to: SocketAddrV6, timeout: Duration) -> Https {
        Https { to, timeout, stop: Arc::default(), http: None }
    }

    /// For another thread: ends the request in progress, and no further one starts.
    pub fn stop(&self) -> Arc<Stop> {
        self.stop.clone()
    }

    fn open(&mut self, timeout: Duration) -> Result<&mut Http<Tls>> {
        if self.stop.is_set() {
            return Err(Error::Cancelled);
        }
        if self.http.is_none() {
            static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
            let config = match CONFIG.get() {
                Some(c) => c.clone(),
                None => CONFIG.get_or_init({
                    let new = tls::client_config()?;
                    || new
                }).clone(),
            };
            // The /Ask waits minutes for its answer; a link that is not there is told sooner
            let within = timeout.min(Duration::from_secs(60));
            self.http = Some(Http::new(Tls::connect(self.to.into(), config, self.stop.clone(), within)?));
        }
        let http = self.http.as_mut().unwrap();
        http.conn.set_write_timeout(timeout);
        Ok(http)
    }

    fn head(&self, path: &str, first: &str, headers: &[(&str, &str)]) -> String {
        let mut out = format!("POST {path} HTTP/1.1\r\nHost: [{}]:{}\r\nAccept-Encoding: identity\r\n{first}", self.to.ip(), self.to.port());
        for (name, value) in headers {
            out += &format!("{name}: {value}\r\n");
        }
        out + "\r\n"
    }

    /// The answer; the connection is closed if it has to be.
    fn answer(&mut self, timeout: Duration) -> Result<(u16, Vec<u8>)> {
        let (status, body, open) = self.http.as_mut().ok_or(Error::Cancelled)?.answer(timeout, MAX_META)?;
        if !open {
            self.http = None;
        }
        Ok((status, body))
    }

    /// Whatever went wrong after a cancel is the cancel
    fn settled<T>(&mut self, result: Result<T>) -> Result<T> {
        if result.is_err() {
            self.http = None;
            if self.stop.is_set() {
                return Err(Error::Cancelled);
            }
        }
        result
    }
}

/// The other side closed the connection
pub(crate) fn closed(e: &Error) -> bool {
    use io::ErrorKind::*;
    matches!(e, Error::Io(e) if matches!(e.kind(), ConnectionReset | ConnectionAborted | BrokenPipe))
}

impl Link for Https {
    /// Sent again only when a connection kept from before turns out to be closed, never after a timeout: a
    /// second /Ask is a second prompt on the phone, which holds the first until the user has answered it.
    fn post(&mut self, path: &str, content_type: &str, body: &[u8], timeout: Duration) -> Result<(u16, Vec<u8>)> {
        let length = body.len().to_string();
        let head = self.head(path, "", &[("Content-Type", content_type), ("Content-Length", &length), ("User-Agent", "AirDrop/1.0"),
                                         ("Connection", "keep-alive")]);
        loop {
            let kept = self.http.is_some();
            let result = (|| {
                self.open(timeout)?.conn.write(&[head.as_bytes(), body])?;
                self.answer(timeout)
            })();
            match self.settled(result) {
                Err(e) if kept && closed(&e) => log::debug!("{path}: the kept connection was closed ({e}); trying a new one"),
                other => return other,
            }
        }
    }

    fn upload(&mut self, headers: &[(&str, &str)], frames: &mut Frames, sent: &mut dyn FnMut(usize), stall: Duration) -> Result<(u16, u64)> {
        const CHUNK: usize = 64 << 10;
        let head = self.head("/Upload", "Transfer-Encoding: chunked\r\n", headers);
        let mut wire = 0;
        let mut send = || -> Result<bool> {
            let http = self.open(stall)?;
            let mut on = http.send(&[head.as_bytes()])?;
            while on && let Some((frame, raw)) = frames.next_frame()? {
                for part in frame.chunks(CHUNK) {
                    on = http.send(&[format!("{:X}\r\n", part.len()).as_bytes(), part, b"\r\n"])?;
                    if !on {
                        return Ok(false);
                    }
                    wire += part.len() as u64;
                }
                sent(raw);
            }
            Ok(on && http.send(&[b"0\r\n\r\n"])?)
        };
        let result = match send() {
            Ok(true) => self.answer(stall),
            // A receiver may refuse in the middle: a full disk, an archive it cannot read
            Ok(false) => {
                let answer = self.answer(Duration::from_secs(2));
                self.http = None; // it still waits for the rest
                answer
            }
            // Its answer may still be there to read after it hung up
            Err(e) if closed(&e) && !self.stop.is_set() => self.answer(Duration::from_secs(2)).map_err(|_| e),
            Err(e) => Err(e),
        };
        match self.settled(result) {
            Ok((status, _)) => Ok((status, wire)),
            Err(e) if closed(&e) => Err(io::Error::new(io::ErrorKind::ConnectionReset,
                format!("the other device closed the connection after {:.1} MB", wire as f64 / 1e6)).into()),
            Err(e) => Err(e),
        }
    }

    fn close(&mut self) {
        self.http = None;
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All that it says comes at once
    struct Says(Vec<u8>);

    impl Conn for Says {
        fn read(&mut self, out: &mut Vec<u8>, _: Option<Duration>) -> Got {
            out.append(&mut self.0);
            Got::Data
        }

        fn write(&mut self, _: &[&[u8]]) -> io::Result<()> {
            Ok(())
        }
    }

    /// Over before the answer: because the link broke off, or not
    struct Over(bool);

    impl Conn for Over {
        fn read(&mut self, _: &mut Vec<u8>, _: Option<Duration>) -> Got {
            Got::End
        }

        fn write(&mut self, _: &[&[u8]]) -> io::Result<()> {
            Ok(())
        }

        fn lost(&self) -> bool {
            self.0
        }
    }

    #[test]
    fn who_ended_it() {
        let why = |lost| Http::new(Over(lost)).answer(STALL, MAX_META).unwrap_err();
        assert!(closed(&why(false)), "{}", why(false));
        assert!(!closed(&why(true)) && why(true).to_string().contains("lost"), "{}", why(true));
    }

    #[test]
    fn not_too_many_headers() {
        let head = |line: &str, n| Http::new(Says(format!("POST /Ask HTTP/1.1\r\n{}\r\n", line.repeat(n)).into())).head(STALL);
        let Ok(Head::Lines(lines)) = head("a: b\r\n", MAX_FIELDS) else { panic!("refused") };
        assert_eq!(headers(&lines[1..]).unwrap().0.len(), MAX_FIELDS);
        for line in ["a: b\r\n", "a:\n", " more of the one before\n"] {
            assert!(head(line, MAX_FIELDS + 1).is_err(), "{line:?}");
        }
    }

    #[test]
    fn room_for_bodies() {
        static BUDGET: Budget = Budget { held: Mutex::new(0), max: 20 << 20 };
        let room = || Arc::new(Room { of: &BUDGET, held: Mutex::new(0) });
        let (one, two, three) = (room(), room(), room());
        let some = vec![0; 1 << 20];
        let with = |room: &Arc<Room>, megabytes: usize| {
            let mut body = Body::new(room, "/Ask");
            (0..megabytes).try_for_each(|_| body.add(&some)).map(|()| body)
        };
        let first = with(&one, 12).ok().unwrap();
        assert_eq!(with(&one, 5).err(), Some(413)); // both of one connection
        assert_eq!(with(&two, 9).err(), Some(503)); // both of all
        let second = with(&two, 8).ok().unwrap();
        // What is usual goes on
        let mut small = Body::new(&three, "/Ask");
        assert_eq!([small.add(&some[..OWN_ROOM as usize]), small.add(&some)], [Ok(()), Err(503)]);
        assert_eq!(*BUDGET.held.hold(), (20 << 20) - 2 * OWN_ROOM);
        drop((first, second, small));
        assert_eq!((*BUDGET.held.hold(), *one.held.hold()), (0, 0));
        assert_eq!(Body::new(&one, "/Discover").add(&some), Err(413));
    }
}
