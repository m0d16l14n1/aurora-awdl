// SPDX-License-Identifier: GPL-2.0-only
//! HTTP/3, frame by frame: strange requests to our server, and what our client sends.

use std::net::SocketAddrV6;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use awdl::cert::Cert;
use awdl::plist::dict;
use awdl::{h3, tls};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig, TransportConfig, VarInt};
use tokio::runtime::{Builder, Runtime};
use tokio::time::{sleep, timeout};

use crate::host::*;

fn runtime() -> Runtime {
    Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap()
}

/// A client that sends what it is told
pub struct Peer {
    rt: Runtime,
    endpoint: Endpoint,
    conn: Connection,
    /// The request that has no answer yet
    open: Option<(SendStream, RecvStream)>,
}

impl Peer {
    pub fn new(to: SocketAddrV6) -> Option<Peer> {
        Peer::with(to, |_| {})
    }

    fn with(to: SocketAddrV6, change: impl FnOnce(&mut TransportConfig)) -> Option<Peer> {
        let rt = runtime();
        let mut tls = (*tls::client_config().unwrap()).clone();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut transport = TransportConfig::default();
        change(&mut transport);
        let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        config.transport_config(Arc::new(transport));
        let (endpoint, conn) = rt.block_on(async {
            let endpoint = Endpoint::client(here(0).into()).unwrap();
            let conn = timeout(LONG, endpoint.connect_with(config, to.into(), "x").unwrap()).await.unwrap();
            (endpoint, conn.ok())
        });
        Some(Peer { rt, endpoint, conn: conn?, open: None })
    }

    /// The other side can have said no before it had all of it
    pub fn send(&mut self, path: &str, body: &[u8]) {
        let request = [head("POST", path, &[]), frame(h3::DATA, body)].concat();
        self.open = self.rt.block_on(async {
            let (mut send, recv) = self.conn.open_bi().await.ok()?;
            let _ = send.write_all(&request).await;
            let _ = send.finish();
            Some((send, recv))
        });
    }

    pub fn answer(&mut self) -> Option<Answer> {
        let (_, mut recv) = self.open.take()?;
        self.rt.block_on(answer(&mut recv))
    }
}

impl Drop for Peer {
    /// So that the other side hears of it
    fn drop(&mut self) {
        self.conn.close(VarInt::from_u32(0x100), b"");
        let _ = self.rt.block_on(async { timeout(Duration::from_secs(1), self.endpoint.wait_idle()).await });
    }
}

fn frame(kind: u64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    h3::put_frame(&mut out, kind, body);
    out
}

fn head(method: &str, path: &str, more: &[(&str, &str)]) -> Vec<u8> {
    let fields = [&[(":method", method), (":scheme", "https"), (":authority", "x"), (":path", path)], more].concat();
    frame(h3::HEADERS, &h3::encode(&fields))
}

/// The headers, and all of the body
fn message(mut data: &[u8]) -> Option<(awdl::upload::Headers, Vec<u8>)> {
    let (mut headers, mut body) = (None, Vec::new());
    while !data.is_empty() {
        let (kind, len, at) = h3::frame(data)?;
        let (this, rest) = data[at..].split_at(len as usize);
        match kind {
            h3::HEADERS => headers = Some(h3::decode(this).unwrap()),
            h3::DATA => body.extend(this),
            other => panic!("a frame of the kind {other}"),
        }
        data = rest;
    }
    Some((headers?, body))
}

async fn answer(recv: &mut RecvStream) -> Option<Answer> {
    let data = timeout(LONG, recv.read_to_end(1 << 20)).await.expect("no answer").ok()?;
    let (headers, body) = message(&data)?;
    assert_eq!(headers.text("content-length"), body.len().to_string());
    Some((headers.text(":status").parse().unwrap(), body))
}

/// A request in these pieces; `end`: whether we say that there is no more
async fn ask(conn: &Connection, pieces: &[&[u8]], end: bool) -> Option<Answer> {
    let (mut send, mut recv) = conn.open_bi().await.ok()?;
    for piece in pieces {
        if send.write_all(piece).await.is_err() {
            break; // refused
        }
        tokio::task::yield_now().await;
    }
    if end {
        let _ = send.finish();
    }
    answer(&mut recv).await
}

// --------------------------------------------------------------------------------------------------- servers

/// The body in frames of all sizes with others in between that mean nothing, cut anywhere
#[test]
fn however_it_comes() {
    let mut dice = Dice(6);
    for round in 0..25 {
        let side = Side::new(Wire::H3, Some(true));
        let peer = Peer::new(side.to).unwrap();
        let size = dice.pick(&[0, 10, 5000, 200_000, 2_000_000]);
        let data = dice.bytes(size);
        let archive = cpio(&[("é.bin", &data), ("2", b"two")]);
        let mut in_frames = |path: &str, mut body: &[u8]| {
            let mut out = head("POST", path, &[("content-type", "application/x-cpio")]);
            while !body.is_empty() {
                let (piece, rest) = body.split_at(dice.pick(&[1, 10, 1000, 65536, 300_000]).min(body.len()));
                body = rest;
                out.extend(frame(h3::DATA, piece));
                match dice.below(10) {
                    0 => out.extend(frame(0x21 + 0x1f * dice.below(1000) as u64, b"never")),
                    1 => out.extend(frame(h3::DATA, b"")),
                    _ => {}
                }
            }
            let pieces = 1 + dice.below(6);
            dice.cut(&out, pieces).into_iter().map(Vec::from).collect::<Vec<_>>()
        };
        for (path, body, status) in [("/Discover", &[][..], 200), ("/Ask", &ask_for(&[("é.bin", size as u64), ("2", 3)]), 200), ("/Upload", &archive, 200), ("/Other", b"abc", 404)] {
            let pieces = in_frames(path, body);
            let pieces: Vec<_> = pieces.iter().map(Vec::as_slice).collect();
            // An iPhone does not end its upload before it has the answer
            let end = path != "/Upload" || round % 2 == 0;
            assert_eq!(peer.rt.block_on(ask(&peer.conn, &pieces, end)).unwrap().0, status, "round {round}, {path}");
        }
        assert_eq!(side.end(), None);
        assert_eq!(side.tree(), Tree::from([("é.bin".into(), Some(data)), ("2".into(), Some(b"two".into()))]));
    }
}

#[test]
fn strange_requests() {
    let side = Side::new(Wire::H3, Some(true));
    let peer = Peer::new(side.to).unwrap();
    for (method, path, size, status) in [("GET", "/Discover", 0, 404), ("PUT", "/Upload", 3, 404), ("POST", "/Discover", 17 << 20, 413), ("POST", "/Ask", 17 << 20, 413)] {
        let request = [head(method, path, &[]), frame(h3::DATA, &vec![0; size])].concat();
        assert_eq!(peer.rt.block_on(ask(&peer.conn, &[&request], true)), Some((status, vec![])), "{method} {path}");
    }
}

/// Requests beside each other, while a question is open
#[test]
fn many_at_once() {
    let side = Side::new(Wire::H3, None);
    let mut peer = Peer::new(side.to).unwrap();
    peer.send("/Ask", &ask_for(&[("a", 1)]));
    side.wait_for_ask();
    peer.rt.block_on(async {
        let others: Vec<_> = (0..100).map(|_| {
            let conn = peer.conn.clone();
            tokio::spawn(async move { ask(&conn, &[&head("POST", "/Discover", &[])], true).await })
        }).collect();
        for other in others {
            assert_eq!(other.await.unwrap().unwrap().0, 200);
        }
    });
    side.host.answer(false);
    assert_eq!(peer.answer(), Some((401, vec![])));
    assert!(side.quiet());
}

/// However many there are, and though nobody wants to hear the answers: others are served.
#[test]
fn uploads_without_a_yes() {
    let side = Side::new(Wire::H3, Some(true));
    let deaf: Vec<_> = (0..3).map(|_| {
        let peer = Peer::with(side.to, |t| { t.stream_receive_window(VarInt::from_u32(0)); }).unwrap();
        let open = peer.rt.block_on(async {
            let mut open = Vec::new();
            for _ in 0..32 {
                let (mut send, recv) = peer.conn.open_bi().await.unwrap();
                send.write_all(&[head("POST", "/Upload", &[]), frame(h3::DATA, b"xxxxxxxxxx")].concat()).await.unwrap();
                open.push((send, recv));
            }
            open
        });
        (peer, open)
    }).collect();
    std::thread::sleep(Duration::from_millis(500));
    let began = Instant::now();
    assert_eq!(Raw::new(Wire::H3, side.to).status("/Discover", b""), Some(200));
    assert!(began.elapsed() < Duration::from_secs(3));
    assert!(side.quiet() && side.tree().is_empty());
    drop(deaf);
}

/// Uploads that nobody said yes to and whose body does not come, with heads as costly to us as they may be
#[cfg(target_os = "linux")]
#[test]
fn what_strangers_can_hold() {
    if !alone("http3::what_strangers_can_hold") {
        return;
    }
    let begin = h3::encode(&[(":method", "POST"), (":scheme", "https"), (":authority", "x"), (":path", "/Upload")]);
    // A byte each for a long line of the fixed table
    let many = [&begin[..], &[0xc0 | 58; 60_000]].concat();
    // Two bytes each in our strings: a name from the table, and a value of this length
    let len = h3::MAX_HEAD as usize - begin.len() - 4;
    let long = [&begin[..], &[0x50, 0x7f, 0x80 | (len - 127) as u8, ((len - 127) >> 7) as u8], &vec![0xff; len]].concat();
    let side = Side::new(Wire::H3, Some(true));
    for (name, field) in [("many", many), ("long", long)] {
        let (before, data) = (megabytes(), frame(h3::HEADERS, &field));
        let held: Vec<_> = (0..12).map(|_| {
            let peer = Peer::new(side.to).unwrap();
            let open = peer.rt.block_on(async {
                let mut open = Vec::new();
                while let Ok(Ok((mut send, recv))) = timeout(Duration::from_millis(100), peer.conn.open_bi()).await {
                    let _ = send.write_all(&data).await;
                    open.push((send, recv));
                }
                open
            });
            assert!(open.len() >= 32, "{name}: {}", open.len());
            (peer, open)
        }).collect();
        std::thread::sleep(Duration::from_millis(300));
        let with = megabytes();
        assert!(with < before + 100, "{name}: {before} MB, then {with} MB");
        drop(held);
    }
    assert!(side.quiet() && side.tree().is_empty());
}

/// It harms nobody but the request itself.
#[test]
fn nonsense() {
    let side = Side::new(Wire::H3, Some(true));
    let mut dice = Dice(7);
    let peer = Peer::new(side.to).unwrap();
    peer.rt.block_on(async {
        for i in 0..200 {
            let (n, junk) = (dice.below(200), dice.bytes(50));
            let data = match dice.below(8) {
                0 => dice.bytes(n),
                1 => [&[1][..], &[255; 8], &[0; 100]].concat(),
                2 => frame(h3::DATA, b"no headers"),
                3 => frame(h3::SETTINGS, b""),
                4 => frame(h3::HEADERS, &junk),
                5 => frame(h3::HEADERS, b""),
                6 => [head("POST", "/Ask", &[]), junk].concat(),
                _ => [head("POST", "/Upload", &[]), frame(h3::SETTINGS, b"")].concat(),
            };
            let Ok(sent) = timeout(Duration::from_secs(1), async {
                if dice.below(5) == 0 {
                    return Some((peer.conn.open_uni().await.ok()?, None));
                }
                let (send, recv) = peer.conn.open_bi().await.ok()?;
                Some((send, Some(recv)))
            }).await else { continue }; // all are taken by requests that never end
            let Some((mut send, _recv)) = sent else { break };
            let _ = send.write_all(&data).await;
            if dice.below(5) == 0 {
                let _ = send.reset(VarInt::from_u32(5));
            }
            if i % 20 == 0 {
                sleep(Duration::from_millis(5)).await;
            }
        } // each stream ends here
    });
    assert_eq!(Raw::new(Wire::H3, side.to).status("/Discover", b""), Some(200));
    assert!(side.tree().is_empty());
}

// --------------------------------------------------------------------------------------------------- clients

/// What a server gets from our client, and what that makes of the answers
#[test]
fn answers() {
    let info = dict([("ReceiverComputerName", "Phone".into())]).to_binary();
    let (folder, paths) = some_files(&mut Dice(8), 300_000);
    let size: usize = tree(folder.path()).values().flatten().map(Vec::len).sum();
    let all = ["/Discover", "/Ask", "/Upload"];
    for (name, answers, result, asked) in [
        ("plain", vec![(200, &info[..]), (200, &info), (200, b"")], "ok", &all[..]),
        ("no", vec![(200, &info), (401, b"")], "declined", &all[..2]),
        ("discover fails", vec![(500, b"")], "/Discover failed with HTTP 500", &all[..1]),
        ("upload fails", vec![(200, &info), (200, &info), (400, b"")], "/Upload failed with HTTP 400", &all),
        ("full", vec![(200, &info), (200, &info), (507, b"")], "The other device has not enough free space", &all),
        ("nonsense", vec![(200, b"hello")], "unreadable property list: neither binary nor XML", &all[..1]),
    ] {
        let rt = runtime();
        let mut tls = (*tls::server_config(&Cert::make("test").unwrap()).unwrap()).clone();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
        let endpoint = rt.block_on(async { Endpoint::server(config, here(0).into()).unwrap() });
        let to = here(endpoint.local_addr().unwrap().port());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (into, answers) = (seen.clone(), answers.into_iter().map(|(status, body)| (status, body.to_vec())).collect::<Vec<(u16, _)>>());
        rt.spawn(async move {
            let mut answers = answers.into_iter();
            for number in 1.. {
                let conn = endpoint.accept().await.unwrap().await.unwrap();
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let request = recv.read_to_end(10 << 20).await.unwrap();
                    into.lock().unwrap().push((number, message(&request).unwrap()));
                    let (status, body) = answers.next().unwrap();
                    let head = frame(h3::HEADERS, &h3::encode(&[(":status", &status.to_string())]));
                    send.write_all(&[head, frame(h3::DATA, &body)].concat()).await.unwrap();
                    send.finish().unwrap();
                }
            }
        });
        assert_eq!(send(Wire::H3, to, &paths, Duration::from_secs(10)).end(), result, "{name}");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.iter().map(|(_, (headers, _))| headers.text(":path")).collect::<Vec<_>>(), asked, "{name}");
        for (number, (headers, body)) in &*seen {
            let path = headers.text(":path");
            assert_eq!(*number, if path == "/Discover" { 1 } else { 2 });
            let mut want = vec![(":method", "POST"), (":scheme", "https"), (":path", path), ("user-agent", "AirDrop/1.0")];
            let size = size.to_string();
            if path == "/Upload" {
                want.extend([("content-type", "application/x-dvzip"), ("totalbytes", &size)]);
                assert_eq!(unpacked(body), tree(folder.path()), "{name}");
            } else {
                want.push(("content-type", "application/octet-stream"));
            }
            want.push((":authority", "")); // the address, which is compared below
            let mut got: Vec<_> = headers.0.iter().map(|(name, value)| (name.as_str(), if name == ":authority" { "" } else { value })).collect();
            got.sort();
            want.sort();
            assert_eq!(got, want);
            assert_eq!(headers.text(":authority"), format!("[::1]:{}", to.port()));
        }
    }
}
