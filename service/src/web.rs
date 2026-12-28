// SPDX-License-Identifier: GPL-2.0-only
//! Plain HTTP/1.1, as TVs and browsers speak it: `Server` answers requests, `Client` makes them.

use std::io::{self, IoSlice, Read, Write};
use std::net::{Shutdown, SocketAddr, SocketAddrV6, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use crate::http::{Conn, Head, Http, Next, chunked, closed, headers, reason, stays_open};
use crate::serve::{self, Busy, Place, Places};
use crate::sock::{self, Stop};
use crate::tls::Got;
use crate::upload::Headers;
use crate::{Error, Result};

/// How long a connection may wait for the next request, and one read or write may take
const PATIENCE: Duration = Duration::from_secs(60);
/// An answer we take
const MAX_ANSWER: u64 = 16 << 20;

/// A socket for one thread, that any other thread can end (`Stop`)
struct Plain {
    sock: TcpStream,
    stop: Arc<Stop>,
}

impl Conn for Plain {
    fn read(&mut self, out: &mut Vec<u8>, timeout: Option<Duration>) -> Got {
        const PIECE: usize = 64 << 10;
        let stop = &self.stop;
        match sock::readable(&self.sock, timeout, &|| stop.is_set()) {
            Ok(true) => {}
            Ok(false) if !stop.is_set() => return Got::Idle,
            _ => return Got::End,
        }
        let before = out.len();
        out.resize(before + PIECE, 0);
        let n = loop {
            match self.sock.read(&mut out[before..]) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                other => break other.unwrap_or(0),
            }
        };
        out.truncate(before + n);
        if n == 0 { Got::End } else { Got::Data }
    }

    fn write(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        let mut slices: Vec<IoSlice> = parts.iter().map(|p| IoSlice::new(p)).collect();
        let mut left = &mut slices[..];
        IoSlice::advance_slices(&mut left, 0); // past the empty ones
        while !left.is_empty() {
            match self.sock.write_vectored(left) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => IoSlice::advance_slices(&mut left, n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // What a socket with a time limit calls it
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out")),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl Drop for Plain {
    fn drop(&mut self) {
        // `Stop` has a second handle to the socket: without this the other side would not see us go
        self.stop.forget();
        let _ = self.sock.shutdown(Shutdown::Write);
    }
}

// ------------------------------------------------------------------------------------------- the server

/// Why a request got no answer of its own
#[derive(Debug)]
pub enum Fault {
    /// This is to be the answer
    Status(u16),
    /// Nobody is there to take one any more, or half of one is out already
    Gone(Error),
}

impl From<Error> for Fault {
    fn from(e: Error) -> Self {
        Fault::Gone(e)
    }
}

impl From<io::Error> for Fault {
    fn from(e: io::Error) -> Self {
        Fault::Gone(e.into())
    }
}

pub type Answered<T = ()> = Result<T, Fault>;

/// What somebody asks for, and the way to answer it
pub struct Request<'a> {
    pub method: String,
    pub path: String,
    /// What came after the question mark
    pub query: String,
    pub headers: Headers,
    pub remote: &'a str,
    http: &'a mut Http<Plain>,
    place: &'a Place,
    /// Keeps the connection open while somebody answers
    busy: Option<Busy>,
    /// Somebody looked at the body, or at least at how long it is
    looked: bool,
    /// The connection stays open for another one
    keep: bool,
    answered: bool,
}

impl Request<'_> {
    /// A body of at most this size may come. How long it is, 0 also if nobody says.
    pub fn expect(&mut self, limit: u64) -> Answered<u64> {
        let text = self.headers.text("Content-Length").trim();
        let size = match text {
            _ if chunked(&self.headers) => 0,
            "" => 0,
            _ if !text.bytes().all(|b| b.is_ascii_digit()) => return Err(Fault::Status(400)),
            _ => text.parse().ok().filter(|n| *n <= limit).ok_or(Fault::Status(413))?,
        };
        self.http.expect_body(&self.headers, limit)?;
        self.looked = true;
        if !self.http.body_over() && self.headers.text("Expect").eq_ignore_ascii_case("100-continue") {
            self.http.conn.write(&[b"HTTP/1.1 100 Continue\r\n\r\n"])?;
        }
        Ok(size)
    }

    /// Hand over the body piece by piece, once `expect` allowed it.
    pub fn each(&mut self, mut take: impl FnMut(&[u8]) -> io::Result<()>) -> Answered {
        self.busy = None; // a stranger may take for ever to send it
        loop {
            match self.http.next(Some(PATIENCE)) {
                Ok(Next::Data(piece)) => take(piece)?,
                Ok(Next::End) => break,
                Ok(Next::Eof) => return Err(io::Error::new(io::ErrorKind::ConnectionReset, "it ended in the middle of a request").into()),
                Ok(Next::Idle) => return Err(crate::http::timed_out(PATIENCE).into()),
                Err(_) => return Err(Fault::Status(400)), // the chunks make no sense, or are too many
            }
        }
        self.busy = Some(self.place.busy());
        Ok(())
    }

    /// All of the body, if it is not longer than this
    pub fn body(&mut self, limit: u64) -> Answered<Vec<u8>> {
        let mut out = Vec::with_capacity(self.expect(limit)? as usize);
        self.each(|piece| {
            out.extend_from_slice(piece);
            Ok(())
        })?;
        Ok(out)
    }

    /// Is a part of the body still on its way?
    fn more_to_come(&self) -> bool {
        if self.looked { !self.http.body_over() } else { chunked(&self.headers) || !matches!(self.headers.text("Content-Length").trim(), "" | "0") }
    }

    /// The head of an answer. The body follows with `write`, as long as Content-Length says; without one it
    /// goes on until the connection ends.
    pub fn begin(&mut self, status: u16, headers: &[(&str, &str)]) -> Answered {
        let sized = status == 204 || headers.iter().any(|(name, _)| *name == "Content-Length");
        self.keep &= sized && !self.more_to_come();
        let mut head = format!("HTTP/1.1 {status} {}\r\n", reason(status));
        for (name, value) in headers {
            head += &format!("{name}: {value}\r\n");
        }
        head += if self.keep { "\r\n" } else { "Connection: close\r\n\r\n" };
        self.answered = true;
        log::debug!("{} {} from {}: {status}", self.method, self.path, self.remote);
        self.write(&[head.as_bytes()])
    }

    pub fn write(&mut self, parts: &[&[u8]]) -> Answered {
        Ok(self.http.conn.write(parts)?)
    }

    /// A whole answer
    pub fn answer(&mut self, status: u16, headers: &[(&str, &str)], body: &[u8]) -> Answered {
        let length = body.len().to_string();
        let mut all = headers.to_vec();
        if status != 204 {
            all.push(("Content-Length", &length));
        }
        self.begin(status, &all)?;
        if self.method == "HEAD" { Ok(()) } else { self.write(&[body]) }
    }

    /// What the socket can do beside that
    pub fn sock(&self) -> &TcpStream {
        &self.http.conn.sock
    }

    /// The server or somebody else ends this connection
    pub fn stopped(&self) -> bool {
        self.http.conn.stop.is_set()
    }

    /// After whoever answers it: can the connection take another request?
    fn done(mut self, result: Answered) -> bool {
        let result = match result {
            Err(Fault::Status(status)) if !self.answered => {
                log::info!("{} {} from {}: refused ({status})", self.method, self.path, self.remote);
                self.keep = false;
                self.answer(status, &[("Content-Type", "text/plain")], format!("{status} {}\n", reason(status)).as_bytes())
            }
            Ok(()) if !self.answered => Err(Fault::Status(500)),
            other => other,
        };
        match result {
            Ok(()) => {}
            Err(why) => {
                log::debug!("{} {} from {} ended: {why:?}", self.method, self.path, self.remote);
                return false;
            }
        }
        if self.more_to_come() {
            // Closing with unread bytes would reset our answer away
            if self.looked || self.http.expect_body(&self.headers, u64::MAX).is_ok() {
                self.http.drain(Duration::from_secs(1));
            }
            return false;
        }
        self.keep
    }
}

/// Until it is stopped or dropped
pub struct Server(serve::Server);

impl Server {
    /// `name` is the one of its thread. `handle` runs on a thread of the connection.
    pub fn start(name: &str, listener: TcpListener, handle: impl Fn(&mut Request) -> Answered + Send + Sync + 'static) -> Result<Server> {
        let talk = move |sock: TcpStream, place: &Arc<Place>| {
            sock.set_nodelay(true)?;
            sock.set_write_timeout(Some(PATIENCE))?;
            let mut http = Http::new(Plain { sock, stop: place.stop.clone() });
            while http.wait(PATIENCE) == Got::Data && let Head::Lines(lines) = http.head(PATIENCE)? {
                let Some(mut request) = read(&lines, place, &mut http) else {
                    http.conn.write(&[b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"])?;
                    http.conn.sock.shutdown(Shutdown::Write)?;
                    while http.conn.read(&mut Vec::new(), Some(Duration::from_secs(1))) == Got::Data {}
                    break;
                };
                let result = handle(&mut request);
                if !request.done(result) {
                    break;
                }
            }
            Ok(())
        };
        Ok(Server(serve::Server::start(name, listener, Places::default(), talk)?))
    }

    pub fn port(&self) -> u16 {
        self.0.port()
    }

    /// Stop taking connections and end those that are open.
    pub fn stop(&mut self) {
        self.0.stop();
    }
}

fn read<'a>(lines: &[String], place: &'a Place, http: &'a mut Http<Plain>) -> Option<Request<'a>> {
    let mut first = lines.first()?.split_whitespace();
    let (Some(method), Some(target), Some(version), None) = (first.next(), first.next(), first.next(), first.next()) else { return None };
    let headers = headers(&lines[1..]).ok().filter(|_| version.starts_with("HTTP/1."))?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Some(Request {
        method: method.into(), path: path.into(), query: query.into(), remote: &place.remote, http, keep: stays_open(version, &headers), headers,
        place, busy: Some(place.busy()), looked: false, answered: false,
    })
}

/// The value of a name in a query, with its %-escapes undone
pub fn query_value(query: &str, name: &str) -> Option<String> {
    let undo = |text: &str| unescape(&text.replace('+', " "));
    query.split('&').filter_map(|pair| pair.split_once('=')).find(|(n, _)| undo(n) == name).map(|(_, value)| undo(value))
}

fn unescape(text: &str) -> String {
    let (mut out, mut rest) = (Vec::with_capacity(text.len()), text.as_bytes());
    while let [byte, after @ ..] = rest {
        let code = after.get(..2).filter(|_| *byte == b'%').and_then(|hex| u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok());
        out.push(code.unwrap_or(*byte));
        rest = if code.is_some() { &after[2..] } else { after };
    }
    String::from_utf8_lossy(&out).into()
}

/// A name as a part of an address
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"_.-~".contains(&b) { out.push(b.into()) } else { out += &format!("%{b:02X}") }
    }
    out
}

// ------------------------------------------------------------------------------------------- the client

/// Requests to one device, over a connection that is kept between them
pub struct Client {
    /// Tried one after the other
    to: Vec<SocketAddr>,
    timeout: Duration,
    stop: Arc<Stop>,
    http: Option<Http<Plain>>,
}

impl Client {
    pub fn new(to: Vec<SocketAddr>, timeout: Duration) -> Client {
        Client { to, timeout, stop: Arc::default(), http: None }
    }

    fn open(&mut self) -> Result<&mut Http<Plain>> {
        if self.http.is_none() {
            let mut error = Error::bad("there is no address for it");
            for to in &self.to {
                match sock::connect(*to, self.timeout, &self.stop) {
                    Ok(sock) => {
                        sock.set_write_timeout(Some(PATIENCE))?;
                        self.http = Some(Http::new(Plain { sock, stop: self.stop.clone() }));
                        break;
                    }
                    Err(e) => error = io::Error::new(e.kind(), format!("no connection to {}: {}", host_of(to), Error::from(e))).into(),
                }
            }
            if self.http.is_none() {
                return Err(error);
            }
        }
        Ok(self.http.as_mut().unwrap())
    }

    /// Connect, unless we are. The address we have there.
    pub fn local_addr(&mut self) -> Result<SocketAddr> {
        Ok(self.open()?.conn.sock.local_addr()?)
    }

    /// The status and body of the answer. A request is sent again only when the connection kept from before
    /// turns out to be closed, never after a timeout.
    pub fn request(&mut self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<(u16, Vec<u8>)> {
        let timeout = self.timeout;
        loop {
            let kept = self.http.is_some();
            let result = self.open().and_then(|http| {
                let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\n", host_of(&http.conn.sock.peer_addr()?));
                for (name, value) in headers {
                    head += &format!("{name}: {value}\r\n");
                }
                if method != "GET" || !body.is_empty() {
                    head += &format!("Content-Length: {}\r\n", body.len());
                }
                head += "\r\n";
                http.conn.write(&[head.as_bytes(), body])?;
                http.answer(timeout, MAX_ANSWER)
            });
            if !matches!(result, Ok((.., true))) {
                self.http = None;
            }
            match result {
                Ok((status, body, _)) => return Ok((status, body)),
                Err(e) if kept && closed(&e) => log::debug!("{path}: the kept connection was closed ({e}); trying a new one"),
                Err(e) => return Err(e),
            }
        }
    }
}

/// An address as it stands in a URL: without the zone, which means nothing to others
pub fn host_of(addr: &SocketAddr) -> String {
    match addr {
        SocketAddr::V4(a) => a.to_string(),
        SocketAddr::V6(a) => SocketAddrV6::new(*a.ip(), a.port(), 0, 0).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(handle: impl Fn(&mut Request) -> Answered + Send + Sync + 'static) -> (Server, SocketAddr) {
        let listener = serve::listen("[::1]:0".parse().unwrap(), |_| {}).unwrap();
        let addr = listener.local_addr().unwrap();
        (Server::start("test", listener, handle).unwrap(), addr)
    }

    fn raw(to: SocketAddr, text: &str) -> String {
        let mut sock = TcpStream::connect(to).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        sock.write_all(text.as_bytes()).unwrap();
        sock.shutdown(Shutdown::Write).unwrap();
        let mut out = String::new();
        sock.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn there_and_back() {
        let (mut server, addr) = server(|r| match &*r.path {
            "/echo" => {
                let body = r.body(200_000)?;
                r.answer(200, &[("X-Query", &r.query.clone())], &body)
            }
            "/nothing" => r.answer(204, &[], b""),
            "/silent" => Ok(()),
            "/open" => {
                r.begin(200, &[])?;
                r.write(&[b"until ", b"", b"the end"])
            }
            _ => Err(Fault::Status(404)),
        });
        let mut c = Client::new(vec!["[::1]:1".parse().unwrap(), addr], Duration::from_secs(5));
        let here = c.local_addr().unwrap();
        let long = vec![7; 200_000];
        assert_eq!(c.request("POST", "/echo?a=b", &[], &long).unwrap(), (200, long.clone()));
        assert_eq!(c.request("PUT", "/echo", &[], b"").unwrap(), (200, vec![]));
        assert_eq!(c.request("GET", "/nothing", &[], b"").unwrap(), (204, vec![]));
        assert_eq!(c.local_addr().unwrap(), here, "one connection for all of them");
        assert_eq!(c.request("GET", "/no", &[], b"").unwrap(), (404, b"404 Not Found\n".to_vec()));
        assert_eq!(c.request("GET", "/open", &[], b"").unwrap(), (200, b"until the end".to_vec()));
        // Refused, though all of it was sent before anybody looked
        assert_eq!(c.request("POST", "/echo", &[], &[0; 200_001]).unwrap().0, 413);
        assert_eq!(c.request("POST", "/no", &[], &long).unwrap().0, 404);
        assert!(c.request("GET", "/silent", &[], b"").is_err());
        assert_eq!(c.request("GET", "/nothing", &[], b"").unwrap().0, 204);
        server.stop();
        assert!(c.request("GET", "/nothing", &[], b"").is_err());
    }

    #[test]
    fn odd_requests() {
        let (_server, addr) = server(|r| {
            let body = r.body(10)?;
            r.answer(200, &[], &body)
        });
        for (request, status) in [
            ("nonsense\r\n\r\n", "400"), ("GET / FTP/1\r\n\r\n", "400"), ("GET / HTTP/1.1\r\nno header\r\n\r\n", "400"),
            ("POST / HTTP/1.1\r\nContent-Length: 11\r\n\r\n", "413"), ("POST / HTTP/1.1\r\nContent-Length: 99999999999999999999999\r\n\r\n", "413"),
            ("POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n", "400"), ("POST / HTTP/1.1\r\nContent-Length: x\r\n\r\n", "400"),
            ("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", "400"),
        ] {
            assert!(raw(addr, request).starts_with(&format!("HTTP/1.1 {status} ")), "{request}");
        }
        let both = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nHEAD / HTTP/1.0\r\n\r\n";
        assert_eq!(raw(addr, both), "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcHTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        assert_eq!(raw(addr, "POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nabc"), "", "half a request");
        let asks = "POST / HTTP/1.1\r\nExpect: 100-continue\r\nConnection: close\r\nContent-Length: 1\r\n\r\nx";
        assert!(raw(addr, asks).starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"));
    }

    /// All the connections one device may have promise a body and send none. It gets another one.
    #[test]
    fn half_a_request_makes_room() {
        let (_server, addr) = server(|r| {
            let body = r.body(10)?;
            r.answer(200, &[], &body)
        });
        let half = || {
            let mut sock = TcpStream::connect(addr).unwrap();
            sock.write_all(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nabc").unwrap();
            sock
        };
        let _open: Vec<TcpStream> = (0..12).map(|_| half()).collect();
        std::thread::sleep(Duration::from_millis(300));
        assert!(raw(addr, "GET / HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 200 "));
    }

    #[test]
    fn escapes() {
        assert_eq!(escape("Фото 1.mp4"), "%D0%A4%D0%BE%D1%82%D0%BE%201.mp4");
        assert_eq!(query_value("a=1&value=%30%2E5+x&value=2", "value").unwrap(), "0.5 x");
        assert_eq!(query_value("%zz=%4", "%zz").unwrap(), "%4");
        assert_eq!(query_value("a", "a"), None);
    }
}
