// SPDX-License-Identifier: GPL-2.0-only
//! HTTP/1.1 over TLS, byte by byte: strange requests to our server, and strange answers to our client.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddrV6, TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use awdl::cert::Cert;
use awdl::plist::dict;
use awdl::tls;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConfig, ServerConnection, StreamOwned};

use crate::host::*;

/// A client that sends what it is told
pub struct Peer(BufReader<StreamOwned<ClientConnection, TcpStream>>);

impl Peer {
    pub fn new(to: SocketAddrV6) -> io::Result<Peer> {
        let sock = TcpStream::connect(to)?;
        sock.set_read_timeout(Some(LONG))?;
        sock.set_write_timeout(Some(LONG))?;
        let mut tls = ClientConnection::new(tls::client_config()?, ServerName::try_from("x").unwrap()).unwrap();
        let mut sock = sock;
        tls.complete_io(&mut sock)?;
        Ok(Peer(BufReader::new(StreamOwned::new(tls, sock))))
    }

    /// It may have hung up already: what it said before is what counts
    pub fn send(&mut self, data: &[u8]) {
        let _ = self.0.get_mut().write_all(data).and_then(|()| self.0.get_mut().flush());
    }

    /// Whether it said that this is the last one, too
    pub fn answer_and_close(&mut self) -> Option<(Answer, bool)> {
        loop {
            let (first, headers) = read_head(&mut self.0)?;
            let status = first.split(' ').nth(1).unwrap().parse().unwrap();
            if status == 100 {
                continue;
            }
            let of = |name: &str| headers.iter().find_map(|h| h.strip_prefix(name)).map(|v| v.trim().to_string());
            let mut body = vec![0; of("content-length:").unwrap().parse().unwrap()];
            self.0.read_exact(&mut body).ok()?;
            return Some(((status, body), of("connection:").as_deref() == Some("close")));
        }
    }

    pub fn answer(&mut self) -> Option<Answer> {
        self.answer_and_close().map(|(answer, _)| answer)
    }

    /// They hung up and said nothing more
    pub fn hung_up(&mut self) -> bool {
        match self.0.read(&mut [0; 100]) {
            Ok(n) => n == 0,
            Err(e) => !matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut),
        }
    }
}

/// The first line, and the headers in small letters
fn read_head(from: &mut impl BufRead) -> Option<(String, Vec<String>)> {
    let mut lines = from.lines().map_while(Result::ok).take_while(|line| !line.is_empty());
    let first = lines.next()?;
    Some((first, lines.map(|line| line.to_lowercase()).collect()))
}

pub fn request(path: &str, body: &[u8]) -> Vec<u8> {
    [format!("POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes(), body].concat()
}

/// The body in chunks of all sizes, written in all the ways that are allowed
fn chunked(dice: &mut Dice, path: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!("POST {path} HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: {}\r\n\r\n", dice.pick(&["chunked", "Chunked"])).into_bytes();
    let mut left = body;
    while !left.is_empty() {
        let (piece, rest) = left.split_at(dice.pick(&[1, 10, 1000, 65536, 300_000]).min(left.len()));
        left = rest;
        let size = match dice.below(3) {
            0 => format!("{:x}", piece.len()),
            1 => format!("{:X}", piece.len()),
            _ => format!("{:08x}", piece.len()),
        };
        out.extend([size.as_str(), dice.pick(&["", "", ";name=value", " "]), dice.pick(&["\r\n", "\r\n", "\n"])].concat().bytes());
        out.extend(piece);
        out.extend(b"\r\n");
    }
    out.extend(["0\r\n", dice.pick(&["", "", "X-Trailer: 1\r\n"]), "\r\n"].concat().bytes());
    out
}

// --------------------------------------------------------------------------------------------------- servers

/// Several requests at once on one connection, their bodies in chunks or not, all of it cut anywhere
#[test]
fn however_it_comes() {
    let mut dice = Dice(5);
    for round in 0..25 {
        let side = Side::new(Wire::Https, Some(true));
        let sizes = [0, 10, 5000, 200_000];
        let files: Vec<(String, Vec<u8>)> = (0..1 + dice.below(3)).map(|i| {
            let size = dice.pick(&sizes);
            (format!("{i} é.bin"), dice.bytes(size))
        }).collect();
        let asked: Vec<_> = files.iter().map(|(name, data)| (name.as_str(), data.len() as u64)).collect();
        let archive = cpio(&files.iter().map(|(name, data)| (name.as_str(), data.as_slice())).collect::<Vec<_>>());
        let mut all = Vec::new();
        for (path, body) in [("/Discover", &[][..]), ("/Ask", &ask_for(&asked)), ("/Upload", &archive), ("/Other", b"abc")] {
            all.extend(if dice.below(2) == 0 { request(path, body) } else { chunked(&mut dice, path, body) });
        }
        all.extend(b"POST /Discover HTTP/1.1\r\nExpect: 100-continue\r\nConnection: close\r\ncontent-length: 0\r\n\r\n");
        let mut peer = Peer::new(side.to).unwrap();
        let pieces = dice.pick(&[1, 3, 30]);
        for piece in dice.cut(&all, pieces) {
            peer.send(piece);
        }
        let got: Vec<_> = (0..5).map(|_| peer.answer_and_close().unwrap()).map(|((status, _), close)| (status, close)).collect();
        assert_eq!(got, [(200, false), (200, false), (200, false), (404, false), (200, false)], "round {round}");
        assert!(peer.hung_up());
        assert_eq!(side.end(), None);
        assert_eq!(side.tree(), files.into_iter().map(|(name, data)| (name, Some(data))).collect());
    }
}

/// It answers with an error, which ends the connection
#[test]
fn strange_requests() {
    let side = Side::new(Wire::Https, Some(true));
    let digits = "1".repeat(9000);
    for (status, request) in [
        (501, "GET / HTTP/1.1\r\n\r\n"),
        (400, "POST /Discover\r\n\r\n"),
        (400, "POST /Discover HTTP/2\r\n\r\n"),
        (400, "POST /Discover HTTP/1.1\r\nContent-Length: -1\r\n\r\n"),
        (400, "POST /Discover HTTP/1.1\r\nContent-Length: x\r\n\r\n"),
        (400, "POST /Ask HTTP/1.1\r\nContent-Length: 99999999999\r\n\r\n"),
        (400, "POST /Upload HTTP/1.1\r\nContent-Length: 9999999999999999\r\n\r\n"),
        (400, "POST /Discover HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nxyz\r\n"),
        (400, "POST /Discover HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabcd\r\n"),
        (400, "POST /Discover HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\nab\r\n0\r\n\r\n"),
        (400, "POST /Discover HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n"),
        (400, "POST /Discover HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n11111111111111111\r\n"),
        (400, &format!("POST /Discover HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{digits}")),
    ] {
        let mut peer = Peer::new(side.to).unwrap();
        peer.send(request.as_bytes());
        assert_eq!(peer.answer_and_close(), Some(((status, vec![]), true)), "{request:.200}");
        assert!(peer.hung_up(), "{request:.200}");
    }
}

/// Connections that say nothing make room, the oldest first
#[test]
fn silence_makes_room() {
    let mut side = Side::new(Wire::Https, Some(true));
    let mut nothing = TcpStream::connect(side.to).unwrap();
    nothing.set_read_timeout(Some(LONG)).unwrap();
    thread::sleep(Duration::from_millis(100));
    let mut silent: Vec<_> = (0..11).map(|_| Raw::new(Wire::Https, side.to)).collect();
    assert_eq!(silent[0].status("/Discover", b""), Some(200));
    assert_eq!(Raw::new(Wire::Https, side.to).status("/Discover", b""), Some(200));
    assert_eq!(nothing.read(&mut [0; 10]).unwrap_or(0), 0);
    assert_eq!(silent[0].status("/Discover", b""), Some(200));
    let mut nothing = TcpStream::connect(side.to).unwrap(); // not even the beginning of TLS
    nothing.set_read_timeout(Some(LONG)).unwrap();
    assert!(side.stop() < Duration::from_secs(1));
    assert_eq!(nothing.read(&mut [0; 10]).unwrap_or(0), 0);
    assert_eq!(TcpStream::connect(side.to).unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
}

/// Requests as big as they may be, which never end; and nothing of them stays.
#[cfg(target_os = "linux")]
#[test]
fn what_strangers_can_hold() {
    static BODY: [u8; 16_777_000] = [0; _];
    if !alone("https::what_strangers_can_hold") {
        return;
    }
    let side = Side::new(Wire::Https, Some(true));
    let (before, mut most) = (megabytes(), 0);
    for _ in 0..3 {
        let big: Vec<_> = (0..12).map(|_| {
            let mut peer = Peer::new(side.to).unwrap();
            thread::spawn(move || {
                peer.send(b"POST /Ask HTTP/1.1\r\nContent-Length: 16777216\r\n\r\n");
                peer.send(&BODY); // there is no room for that many
                peer
            })
        }).collect();
        let big: Vec<_> = big.into_iter().map(|t| t.join().unwrap()).collect();
        thread::sleep(Duration::from_millis(300));
        most = most.max(megabytes());
        drop(big);
        thread::sleep(Duration::from_millis(300));
    }
    let after = megabytes();
    // All of it would be 192
    assert!((64..140).contains(&most) && after < 60, "{before} MB, {most} MB with all of them, {after} MB without");
}

// --------------------------------------------------------------------------------------------------- clients

/// What a server does once it has answered
#[derive(Clone, Copy, PartialEq)]
enum Then {
    Keep,
    Close,
    /// Answers in the middle of the body, and hangs up
    Early,
    /// Answers in the middle of the body, and then neither reads on nor hangs up until it is told to
    Stand,
}

use Then::*;

/// One request as it came: the number of the connection, the head, and the body
type Seen = (usize, Vec<String>, Vec<u8>);

/// A server that writes down what it gets, and answers what it was told
struct Recorder {
    listener: TcpListener,
    config: Arc<ServerConfig>,
}

impl Recorder {
    fn new() -> Recorder {
        Recorder { listener: TcpListener::bind(here(0)).unwrap(), config: tls::server_config(&Cert::make("test").unwrap()).unwrap() }
    }

    fn to(&self) -> SocketAddrV6 {
        here(self.listener.local_addr().unwrap().port())
    }

    fn accept(&self) -> BufReader<StreamOwned<ServerConnection, TcpStream>> {
        let (sock, _) = self.listener.accept().unwrap();
        sock.set_read_timeout(Some(LONG)).unwrap();
        BufReader::new(StreamOwned::new(ServerConnection::new(self.config.clone()).unwrap(), sock))
    }

    fn run(self, answers: Vec<(Vec<u8>, Then)>) -> (JoinHandle<Vec<Seen>>, mpsc::Sender<()>) {
        let (let_go, wait) = mpsc::channel();
        let thread = thread::spawn(move || {
            let (mut seen, mut answers, mut number) = (Vec::new(), answers.into_iter().peekable(), 0);
            while answers.peek().is_some() {
                let mut conn = self.accept();
                number += 1;
                while answers.peek().is_some() {
                    let Some((first, headers)) = read_head(&mut conn) else { break };
                    let (answer, then) = answers.next().unwrap();
                    let mut body = vec![0; 100];
                    match then {
                        Early | Stand => conn.read_exact(&mut body).unwrap(),
                        _ => body = read_body(&headers, &mut conn),
                    }
                    seen.push((number, [vec![first], headers].concat(), body));
                    for piece in answer.chunks(if answer.len() < 300 { 7 } else { 1000 }) {
                        conn.get_mut().write_all(piece).and_then(|()| conn.get_mut().flush()).unwrap();
                    }
                    if then == Stand {
                        let _ = wait.recv_timeout(LONG);
                    }
                    if then != Keep {
                        conn.get_mut().conn.send_close_notify();
                        let _ = conn.get_mut().flush();
                        break;
                    }
                }
            }
            seen
        });
        (thread, let_go)
    }
}

fn read_body(headers: &[String], from: &mut impl BufRead) -> Vec<u8> {
    if let Some(length) = headers.iter().find_map(|h| h.strip_prefix("content-length: ")) {
        let mut body = vec![0; length.parse().unwrap()];
        from.read_exact(&mut body).unwrap();
        return body;
    }
    let mut out = Vec::new();
    loop {
        let mut line = String::new();
        from.read_line(&mut line).unwrap();
        let size = usize::from_str_radix(line.strip_suffix("\r\n").unwrap(), 16).unwrap();
        assert!(size <= 65536);
        let mut chunk = vec![0; size + 2];
        from.read_exact(&mut chunk).unwrap();
        assert!(chunk.ends_with(b"\r\n"));
        if size == 0 {
            return out;
        }
        out.extend(&chunk[..size]);
    }
}

fn answer(status: u16, body: &[u8], more: &str) -> Vec<u8> {
    [format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n{more}\r\n", body.len()).as_bytes(), body].concat()
}

/// What our client makes of the answers it may get, and on which connections it asks
#[test]
fn strange_answers() {
    let info = dict([("ReceiverComputerName", "Phone".into()), ("ReceiverModelName", "iPhone".into())]).to_binary();
    let (yes, ok) = (answer(200, &info, ""), answer(200, b"", ""));
    let plain = |head: &str| [head.as_bytes(), &info].concat();
    let in_chunks = [format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n", info.len()).as_bytes(), &info, b"\r\n0\r\n\r\n"].concat();
    let (folder, paths) = some_files(&mut Dice(2), 300_000);
    let size: usize = tree(folder.path()).values().flatten().map(Vec::len).sum();
    let all = [(1, "/discover"), (2, "/ask"), (2, "/upload")];
    let again = [(1, "/discover"), (2, "/ask"), (3, "/upload")];
    for (name, answers, result, asked) in [
        ("plain", vec![(yes.clone(), Keep), (yes.clone(), Keep), (ok.clone(), Keep)], "ok", &all[..]),
        ("chunked", vec![(in_chunks.clone(), Keep), (in_chunks.clone(), Keep), (in_chunks, Keep)], "ok", &all),
        ("until the end", vec![(plain("HTTP/1.1 200 OK\r\n\r\n"), Close), (yes.clone(), Keep), (b"HTTP/1.0 200 OK\r\n\r\n".into(), Close)], "ok", &all),
        ("continue", vec![([b"HTTP/1.1 100 Continue\r\n\r\n", &yes[..]].concat(), Keep), (yes.clone(), Keep), (ok.clone(), Keep)], "ok", &all),
        ("close after yes", vec![(yes.clone(), Keep), (answer(200, &info, "Connection: close\r\n"), Close), (ok, Keep)], "ok", &again),
        ("no", vec![(yes.clone(), Keep), (answer(401, b"", ""), Keep)], "declined", &all[..2]),
        ("no, and gone", vec![(yes.clone(), Keep), (answer(401, b"", "Connection: close\r\n"), Close)], "declined", &all[..2]),
        ("discover fails", vec![(answer(500, b"", ""), Keep)], "/Discover failed with HTTP 500", &all[..1]),
        ("upload fails", vec![(yes.clone(), Keep), (yes.clone(), Keep), (answer(400, b"", ""), Close)], "/Upload failed with HTTP 400", &all),
        ("full", vec![(yes.clone(), Keep), (yes.clone(), Keep), (answer(507, b"", ""), Close)], "The other device has not enough free space", &all),
        ("gone without a word", vec![(yes.clone(), Keep), (vec![], Close)], "ConnectionReset", &all[..2]),
        ("nonsense", vec![(yes.clone(), Keep), (b"hello\r\n\r\n".into(), Close)], "the other device gave an answer that is not HTTP", &all[..2]),
    ] {
        let server = Recorder::new();
        let to = server.to();
        let (server, _let_go) = server.run(answers);
        assert_eq!(send(Wire::Https, to, &paths, Duration::from_secs(10)).end(), result, "{name}");
        let seen = server.join().unwrap();
        let got: Vec<_> = seen.iter().map(|(n, head, _)| (*n, head[0].split(' ').nth(1).unwrap().to_lowercase())).collect();
        assert!(got.iter().map(|(n, path)| (*n, path.as_str())).eq(asked.iter().copied()), "{name}: {got:?}");
        for (_, head, body) in &seen {
            let host = format!("host: [::1]:{}", to.port());
            assert_eq!(head[1..3], [host.as_str(), "accept-encoding: identity"]);
            if head[0].starts_with("POST /Upload") {
                assert_eq!(head[3..], ["transfer-encoding: chunked", "user-agent: airdrop/1.0", &format!("totalbytes: {size}"),
                                       "content-type: application/x-dvzip", "connection: keep-alive"]);
                assert_eq!(unpacked(body), tree(folder.path()), "{name}");
            } else {
                assert_eq!(head[3..], ["content-type: application/octet-stream", &format!("content-length: {}", body.len()),
                                       "user-agent: airdrop/1.0", "connection: keep-alive"]);
            }
        }
    }
}

/// The upload finds that the kept connection was closed, and does not try again: what would be asked then?
#[test]
fn closed_after_the_yes() {
    let yes = answer(200, &dict([]).to_binary(), "");
    let (_folder, paths) = some_files(&mut Dice(3), 300_000);
    let server = Recorder::new();
    let to = server.to();
    let (server, _let_go) = server.run(vec![(yes.clone(), Keep), (yes, Close)]);
    let result = send(Wire::Https, to, &paths, Duration::from_secs(10)).end();
    assert_eq!(result, "ConnectionReset");
    assert_eq!(server.join().unwrap().len(), 2);
}

/// The disk of the receiver is full: it says so while we send. Then it hangs up, or it does nothing at all.
#[test]
fn refused_in_the_middle() {
    let yes = answer(200, &dict([]).to_binary(), "");
    let (_folder, paths) = big_file();
    for then in [Early, Stand] {
        let server = Recorder::new();
        let to = server.to();
        let full = [b"HTTP/1.1 100 Continue\r\n\r\n", &answer(507, b"", "")[..]].concat();
        let (server, let_go) = server.run(vec![(yes.clone(), Keep), (yes.clone(), Keep), (full, then)]);
        let began = Instant::now();
        let result = send(Wire::Https, to, &paths, Duration::from_secs(10)).end();
        // On one computer the answer can be lost with the connection; that must be all that can happen
        assert!(result == "The other device has not enough free space" || then == Early && result == "ConnectionReset", "{result}");
        assert!(began.elapsed() < Duration::from_secs(5));
        let _ = let_go.send(());
        server.join().unwrap();
    }
}

/// Every "go on" is something, but the time is for the answer.
#[test]
fn an_answer_that_never_comes() {
    let server = Recorder::new();
    let to = server.to();
    let drip = thread::spawn(move || {
        let mut conn = server.accept();
        while conn.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n").and_then(|()| conn.get_mut().flush()).is_ok() {
            thread::sleep(Duration::from_millis(50));
        }
    });
    let (_folder, paths) = some_files(&mut Dice(4), 1000);
    let began = Instant::now();
    assert_eq!(send(Wire::Https, to, &paths, Duration::from_secs(1)).end(), "TimedOut");
    assert!(began.elapsed() < Duration::from_secs(4));
    drip.join().unwrap();
}
