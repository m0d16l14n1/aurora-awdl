// SPDX-License-Identifier: GPL-2.0-only
//! File sharing over HTTP/3: the same three requests as over HTTPS (see `http`), which a Mac or an iPhone
//! uses when it finds our `_asquic._udp` service.

use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::thread;
use std::time::{Duration, Instant};

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig, Connection, ConnectionError, Endpoint, EndpointConfig, Incoming, ReadError, RecvStream, SendStream, ServerConfig,
    TokioRuntime, TransportConfig, VarInt, WriteError,
};
use socket2::{Domain, Socket, Type};
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::sync::Notify;
use tokio::task::{JoinHandle, spawn_blocking};
use tokio::time::{sleep, timeout};

use crate::archive::Frames;
use crate::cert::Cert;
use crate::h3;
use crate::http::{
    AFTER_UPLOAD_IDLE, BODY_TIME, Body, FIRST_REQUEST, HANDSHAKE_TIMEOUT, Host, Link, MAX_META, Room, STALL, closed,
    failure_status, respond, timed_out,
};
use crate::plist::Plist;
use crate::serve::{Place, Places};
use crate::sock::{self, Stop};
use crate::tls;
use crate::upload::{Granted, Headers, IDLE_TIMEOUT, IncomingUpload, Receiver, UploadGrant};
use crate::{Error, Result};

/// No packet of the other side for this long: it is gone. As long as TCP takes for that (see `sock::tune`)
const GONE: Duration = Duration::from_secs(if cfg!(test) { 6 } else { 120 });
/// Whoever is there but has nothing to say is asked for a sign of life: a person may take minutes for the
/// answer to a request, and a phone to fetch what it is going to send.
const ALIVE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });
/// A connection to us that nobody uses is kept for this long
const UNUSED: Duration = Duration::from_secs(if cfg!(test) { 8 } else { 300 });
/// What the other side may send before we have read it, over one connection
const CONNECTION_WINDOW: u32 = 32 << 20;
/// and before anybody said yes to it: with pieces missing in front, all of it lies in our memory
const STRANGER_WINDOW: u32 = 1 << 20;
const STREAM_WINDOW: u32 = 16 << 20;
/// What fits into the 1484 bytes of awdl0 after the headers of IPv6 and UDP. Were it too much for the way
/// to somebody, the losses would bring it down to 1200.
const PAYLOAD: u16 = 1484 - 40 - 8;
/// A connection holds this much ready to send, not the whole file
const SEND_AHEAD: u64 = 4 << 20;
/// No sign of the other side for this long in the middle of an upload: it is gone
const SILENCE: Duration = Duration::from_secs(60);
const CONNECT: Duration = Duration::from_secs(10);
const GOODBYE: Duration = Duration::from_secs(1);
const REQUESTS: u32 = 32;
/// For the head of a request to come, all of it
const HEAD_TIME: Duration = if cfg!(test) { Duration::from_secs(1) } else { STALL };
/// and for an upload to begin after its head: as long as it may pause later on
const FIRST_BYTE: Duration = if cfg!(test) { Duration::from_secs(1) } else { IDLE_TIMEOUT };
/// Read from a stream in one go
const PIECE: usize = 256 << 10;

const NO_ERROR: VarInt = VarInt::from_u32(0x100);
const CANCELLED: VarInt = VarInt::from_u32(0x10c);
const MESSAGE_ERROR: VarInt = VarInt::from_u32(0x10e);

// ------------------------------------------------------------------------------------------------ both ends

fn error(kind: io::ErrorKind, text: impl Into<String>) -> Error {
    io::Error::new(kind, text.into()).into()
}

fn lost(e: ConnectionError) -> Error {
    match e {
        ConnectionError::LocallyClosed => error(io::ErrorKind::ConnectionAborted, "the connection was closed here"),
        ConnectionError::TimedOut => tls::link_lost().into(),
        e => error(io::ErrorKind::ConnectionReset, format!("the other device closed the connection ({e})")),
    }
}

fn unread(e: ReadError) -> Error {
    match e {
        ReadError::ConnectionLost(e) => lost(e),
        ReadError::Reset(_) => error(io::ErrorKind::ConnectionReset, "the other device stopped it"),
        e => error(io::ErrorKind::Other, e.to_string()),
    }
}

fn unwritten(e: WriteError) -> Error {
    match e {
        WriteError::ConnectionLost(e) => lost(e),
        WriteError::Stopped(_) => error(io::ErrorKind::ConnectionReset, "the other device does not take any more"),
        e => error(io::ErrorKind::Other, e.to_string()),
    }
}

fn unusable(e: impl std::fmt::Display) -> Error {
    Error::bad(format!("HTTP/3: {e}"))
}

enum Either<A, B> {
    Left(A),
    Right(B),
}

/// What is ready first; `a` if both are
async fn first<A, B>(a: impl Future<Output = A>, b: impl Future<Output = B>) -> Either<A, B> {
    let (mut a, mut b) = (pin!(a), pin!(b));
    std::future::poll_fn(|cx| match a.as_mut().poll(cx) {
        Poll::Ready(v) => Poll::Ready(Either::Left(v)),
        Poll::Pending => b.as_mut().poll(cx).map(Either::Right),
    }).await
}

/// One thread for the network, which answers the other side whatever we are busy with, and more for work
/// that has to wait: for a disk, or for a person.
fn runtime() -> io::Result<Runtime> {
    Builder::new_multi_thread().worker_threads(1).max_blocking_threads(64).thread_name("awdl-h3").enable_all().build()
}

fn endpoint(rt: &Runtime, addr: SocketAddrV6, server: Option<ServerConfig>) -> Result<Endpoint> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
    #[cfg(target_os = "linux")]
    let _ = sock.set_freebind_v6(server.is_some());
    // It has to hold a whole burst: what does not fit looks like loss
    for receive in [true, false] {
        sock::grow_buffer(&sock, receive, sock::BUFFER);
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    let _inside = rt.enter();
    let mut config = EndpointConfig::default();
    config.grease_quic_bit(false);
    Ok(Endpoint::new(config, server, sock.into(), Arc::new(TokioRuntime))?)
}

fn transport(window: u32) -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.max_idle_timeout(GONE.try_into().ok()).keep_alive_interval(Some(ALIVE))
        .receive_window(window.into()).stream_receive_window(STREAM_WINDOW.into()).send_window(SEND_AHEAD)
        .initial_mtu(PAYLOAD).mtu_discovery_config(None)
        .max_concurrent_bidi_streams(REQUESTS.into()).max_concurrent_uni_streams(8u32.into());
    Arc::new(t)
}

/// The streams beside the requests: ours, and what comes on theirs is of no use to us. Nor are datagrams, but one
/// that nobody reads would be kept, and the whole packet with it.
fn greet(conn: &Connection) {
    let theirs = conn.clone();
    tokio::spawn(async move { while theirs.read_datagram().await.is_ok() {} });
    let conn = conn.clone();
    tokio::spawn(async move {
        let mut ours = Vec::new(); // kept as long as the connection: that one ends is an error to the other side
        for begin in h3::STREAMS {
            let Ok(mut s) = conn.open_uni().await else { return };
            if s.write_all(begin).await.is_err() {
                return;
            }
            ours.push(s);
        }
        while let Ok(mut theirs) = conn.accept_uni().await {
            tokio::spawn(async move {
                let mut buf = [0; 1024];
                while let Ok(Some(_)) = theirs.read(&mut buf).await {}
            });
        }
    });
}

/// What comes next on a stream
enum Step {
    Head(Headers),
    /// Some of the body: `take` it
    Data,
    End,
}

/// One direction of a request: headers, then the body in frames
struct Reader {
    recv: RecvStream,
    buf: Vec<u8>,
    at: usize,
    end: usize,
    /// Still to come of the DATA frame, or of one nobody needs
    data: u64,
    skip: u64,
}

impl Reader {
    fn new(recv: RecvStream) -> Reader {
        Reader { recv, buf: vec![0; 16 << 10], at: 0, end: 0, data: 0, skip: 0 }
    }

    /// May be given up at any time and called again: nothing is lost.
    async fn step(&mut self) -> Result<Step> {
        loop {
            let here = &self.buf[self.at..self.end];
            if self.skip > 0 {
                let n = self.skip.min(here.len() as u64);
                self.at += n as usize;
                self.skip -= n;
                if self.skip == 0 {
                    continue;
                }
            } else if self.data > 0 {
                if !here.is_empty() {
                    return Ok(Step::Data);
                }
            } else if let Some((kind, len, head)) = h3::frame(here) {
                match kind {
                    h3::DATA => {
                        (self.at, self.data) = (self.at + head, len);
                        continue;
                    }
                    h3::HEADERS if len > h3::MAX_HEAD => return Err(unusable("endless headers")),
                    h3::HEADERS if (here.len() - head) as u64 >= len => {
                        let all = &here[head..head + len as usize];
                        self.at += head + len as usize;
                        return Ok(Step::Head(h3::decode(all)?));
                    }
                    h3::HEADERS => {}
                    _ if h3::misplaced(kind) => return Err(unusable(format!("a frame of kind {kind} in a request"))),
                    _ => {
                        (self.at, self.skip) = (self.at + head, len);
                        continue;
                    }
                }
            }
            if !self.fill().await? {
                let whole = self.at == self.end && self.data == 0 && self.skip == 0;
                return if whole { Ok(Step::End) } else { Err(unusable("a request that breaks off")) };
            }
        }
    }

    async fn fill(&mut self) -> Result<bool> {
        self.buf.copy_within(self.at..self.end, 0);
        (self.at, self.end) = (0, self.end - self.at);
        if self.end == self.buf.len() {
            self.buf.resize(2 * self.end, 0);
        }
        let n = self.recv.read(&mut self.buf[self.end..]).await.map_err(unread)?;
        self.end += n.unwrap_or(0);
        Ok(n.is_some())
    }

    fn take(&mut self) -> &[u8] {
        let n = self.data.min((self.end - self.at) as u64) as usize;
        (self.at, self.data) = (self.at + n, self.data - n as u64);
        &self.buf[self.at - n..self.at]
    }

    /// Read on without a use for it until the end, but not for longer than this
    async fn drain(mut self, time: Duration) {
        let rest = async {
            while !matches!(self.step().await, Ok(Step::End) | Err(_)) {
                self.take();
            }
        };
        let _ = timeout(time, rest).await;
        let _ = self.recv.stop(NO_ERROR);
    }
}

// --------------------------------------------------------------------------------------------- taking files

fn server_config(cert: &Cert) -> Result<ServerConfig> {
    let mut tls = (*tls::server_config(cert)?).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).map_err(unusable)?));
    config.transport_config(transport(STRANGER_WINDOW));
    Ok(config)
}

pub struct Server {
    rt: Option<Runtime>,
    endpoint: Endpoint,
    port: u16,
}

impl Server {
    pub fn start(addr: SocketAddrV6, cert: &Cert, host: Arc<dyn Host>) -> Result<Server> {
        let rt = runtime()?;
        let endpoint = endpoint(&rt, addr, Some(server_config(cert)?))?;
        let port = endpoint.local_addr()?.port();
        rt.spawn(accept(endpoint.clone(), host));
        Ok(Server { rt: Some(rt), endpoint, port })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Stop taking connections and end those that are open.
    pub fn stop(&mut self) {
        let Some(rt) = self.rt.take() else { return };
        self.endpoint.close(NO_ERROR, b"");
        // Word of it goes out at once. That it arrived nobody has to wait for.
        let _ = rt.block_on(async { timeout(Duration::from_millis(200), self.endpoint.wait_idle()).await });
        rt.shutdown_timeout(Duration::from_secs(2)); // uploads clean up, and questions are taken back
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn accept(endpoint: Endpoint, host: Arc<dyn Host>) {
    let places = Arc::new(Places::default());
    while let Some(new) = endpoint.accept().await {
        match Place::take(&places, &new.remote_address().ip().to_string()) {
            Some(place) => {
                tokio::spawn(connection(new, Arc::new(place), host.clone()));
            }
            None => new.refuse(),
        }
    }
}

/// The other end of one connection
struct Caller {
    host: Arc<dyn Host>,
    granted: Granted,
    room: Arc<Room>,
    conn: Connection,
}

impl Caller {
    /// Something big may come now
    fn widen(&self) {
        self.conn.set_receive_window(CONNECTION_WINDOW.into());
    }
}

async fn connection(new: Incoming, place: Arc<Place>, host: Arc<dyn Host>) {
    let gone = Arc::new(Notify::new());
    let stop = gone.clone();
    let _ = place.stop.by(move || stop.notify_one());
    let ready = timeout(HANDSHAKE_TIMEOUT, async { new.accept()?.await });
    let conn = match first(gone.notified(), ready).await {
        Either::Right(Ok(Ok(conn))) => conn,
        Either::Right(Ok(Err(e))) => return log::info!("HTTP/3 from {}: no connection: {e}", place.remote),
        Either::Right(Err(_)) | Either::Left(()) => return,
    };
    let ours = conn.clone();
    if place.stop.by(move || ours.close(NO_ERROR, b"")).is_err() {
        return conn.close(NO_ERROR, b"");
    }
    log::info!("HTTP/3 connection from {}", place.remote);
    greet(&conn);
    let caller = Arc::new(Caller { granted: Granted::new(host.clone(), place.clone()), host, room: Arc::default(), conn: conn.clone() });
    let mut next = timeout(FIRST_REQUEST, conn.accept_bi()).await.unwrap_or_else(|_| {
        conn.close(NO_ERROR, b"");
        Err(ConnectionError::LocallyClosed)
    });
    loop {
        match next {
            Ok((send, recv)) => tokio::spawn(request(caller.clone(), send, Reader::new(recv))),
            Err(e) => break log::info!("HTTP/3 connection from {} ended: {e}", place.remote),
        };
        next = loop {
            let left = UNUSED.saturating_sub(place.idle());
            match timeout(left, conn.accept_bi()).await {
                Ok(next) => break next,
                Err(_) if left.is_zero() => conn.close(NO_ERROR, b""), // and that is what comes next
                Err(_) => {}
            }
        };
    }
    place.stop.forget();
}

async fn request(caller: Arc<Caller>, mut send: SendStream, mut r: Reader) {
    let remote = &*caller.granted.place.remote;
    let Ok(Ok(Step::Head(headers))) = timeout(HEAD_TIME, r.step()).await else {
        log::debug!("HTTP/3 from {remote}: a stream without a request");
        let _ = send.reset(MESSAGE_ERROR);
        return;
    };
    let (post, path) = (headers.text(":method") == "POST", headers.text(":path").to_string());
    caller.granted.place.heard();
    if post {
        caller.host.peer(remote);
    }
    if post && path == "/Upload" {
        return upload(caller, send, r, headers).await;
    }
    let mut body = Body::new(&caller.room, &path);
    let all = async {
        loop {
            match r.step().await {
                Ok(Step::Data) => body.add(r.take())?,
                Ok(Step::Head(_)) => {} // after the body: nothing we know
                Ok(Step::End) => return Ok(()),
                Err(e) => {
                    log::warn!("HTTP/3 {path} from {remote}: {e}");
                    return Err(400);
                }
            }
        }
    };
    if let Err(status) = timeout(BODY_TIME, all).await.unwrap_or(Err(400)) {
        drop(body); // the next request has the room again
        return refuse(send, r, &path, status).await;
    }
    if !post {
        answer(&mut send, &path, 404, None).await;
        return;
    }
    // On a thread of its own: an /Ask waits for the user, and the network must go on meanwhile
    let busy = caller.granted.place.busy();
    let gone = Arc::new(AtomicBool::new(false));
    let mut work = spawn_blocking({
        let (caller, gone, path) = (caller.clone(), gone.clone(), path.clone());
        move || respond(&*caller.host, &path, &body.data, &caller.granted, &mut || gone.load(Ordering::Acquire))
    });
    let done = match first(&mut work, send.stopped()).await {
        Either::Left(done) => done,
        Either::Right(_) => {
            gone.store(true, Ordering::Release);
            work.await
        }
    };
    let (status, payload) = done.unwrap_or((500, None));
    if path == "/Ask" && status == 200 {
        caller.widen();
    }
    drop(busy); // a stranger may never take the answer
    answer(&mut send, &path, status, payload.as_ref()).await;
}

/// False if the peer does not take the answer: that is never an error of the request itself.
async fn answer(send: &mut SendStream, path: &str, status: u16, payload: Option<&Plist>) -> bool {
    let body = payload.map(Plist::to_binary).unwrap_or_default();
    let mut out = Vec::new();
    h3::put_frame(&mut out, h3::HEADERS, &h3::encode(&[
        (":status", &status.to_string()), ("content-type", "application/octet-stream"), ("content-length", &body.len().to_string()),
    ]));
    if !body.is_empty() {
        h3::put_frame(&mut out, h3::DATA, &body);
    }
    let sent = timeout(STALL, send.write_all(&out)).await;
    let taken = matches!(sent, Ok(Ok(()))) && send.finish().is_ok();
    log::info!("HTTP/3 {path}: {} {status} ({} bytes)", if taken { "answered" } else { "nobody took our answer" }, body.len());
    taken
}

/// Answer a request nobody reads to its end. It is read a moment longer: a sender that is stopped at once
/// may not look for the answer.
async fn refuse(mut send: SendStream, r: Reader, path: &str, status: u16) {
    if answer(&mut send, path, status, None).await {
        r.drain(Duration::from_secs(2)).await;
    }
}

/// Straight to the disk, and answered as soon as the archive is whole
async fn upload(caller: Arc<Caller>, mut send: SendStream, mut r: Reader, headers: Headers) {
    // It begins with its first byte: an empty one is none
    match timeout(FIRST_BYTE, r.step()).await {
        Ok(Ok(Step::Data)) => {}
        Ok(Ok(_)) => {
            log::info!("HTTP/3 upload: 0 bytes (no body) from {}", caller.granted.place.remote);
            answer(&mut send, "/Upload", 200, None).await;
            return;
        }
        Ok(Err(e)) => return log::info!("HTTP/3 upload from {}: {e}", caller.granted.place.remote),
        Err(_) => {
            log::info!("HTTP/3 upload from {}: {}", caller.granted.place.remote, timed_out(FIRST_BYTE));
            return refuse(send, r, "/Upload", 400).await;
        }
    }
    // Only one with a yes is worth a thread: there are not so many of those
    let Some(grant) = caller.granted.take() else {
        log::warn!("HTTP/3 upload from {} refused: it has no accepted request", caller.granted.place.remote);
        return refuse(send, r, "/Upload", 401).await;
    };
    caller.widen();
    let (rt, _busy) = (Handle::current(), caller.granted.place.busy());
    if let Ok(Some((send, r, status))) = spawn_blocking(move || take_upload(&rt, &caller, grant, send, r, headers)).await {
        refuse(send, r, "/Upload", status).await;
    }
}

/// What to refuse it with, if it was not taken and not cancelled
fn take_upload(rt: &Handle, caller: &Caller, grant: UploadGrant, mut send: SendStream, mut r: Reader, headers: Headers) -> Option<(SendStream, Reader, u16)> {
    let remote = &*caller.granted.place.remote;
    let cancel = Arc::new(Notify::new());
    let to: Arc<dyn Receiver> = caller.host.clone();
    let stop = cancel.clone();
    let mut up = match IncomingUpload::new(to, remote, headers, Some(grant.clone()), "h3-", Arc::new(move || stop.notify_one())) {
        Ok(up) => up,
        Err(e) => {
            log::warn!("HTTP/3 upload from {remote}: no place for it: {e}");
            caller.host.grants().put_back(remote, grant);
            return Some((send, r, if matches!(e, Error::Io(_)) { 507 } else { 400 }));
        }
    };
    r.buf.resize(PIECE.max(r.buf.len()), 0);
    let result = loop {
        match up.feed(r.take()) {
            Ok(true) => break Ok(()),
            Ok(false) => {}
            Err(e) => break Err(e),
        }
        match rt.block_on(async { first(cancel.notified(), timeout(IDLE_TIMEOUT, r.step())).await }) {
            Either::Left(()) => break Err(Error::Cancelled),
            Either::Right(Err(_)) => break Err(timed_out(IDLE_TIMEOUT)),
            Either::Right(Ok(Err(e))) => break Err(e),
            Either::Right(Ok(Ok(Step::End))) => break up.finish(), // an error unless the archive is whole
            Either::Right(Ok(Ok(_))) => {}
        }
    };
    if let Err(e) = result {
        up.failed(&e);
        if up.check_cancelled().is_err() {
            let _ = (send.reset(CANCELLED), r.recv.stop(CANCELLED));
            return None;
        }
        return Some((send, r, failure_status(&e)));
    }
    // The sender does not wait for the files to be moved to Downloads, nor for the end of its own body (some
    // hold it back until they are answered).
    let ended = matches!(rt.block_on(async { timeout(Duration::ZERO, r.step()).await }), Ok(Ok(Step::End)));
    rt.block_on(answer(&mut send, "/Upload", 200, None));
    up.deliver(if ended { "its end" } else { "the complete archive" });
    if !ended {
        rt.spawn(r.drain(AFTER_UPLOAD_IDLE));
    }
    None
}

// -------------------------------------------------------------------------------------------- sending files

type Answer = Result<(u16, Vec<u8>)>;

async fn read_answer(mut r: Reader) -> Answer {
    let (mut status, mut body) = (0, Vec::new());
    loop {
        match r.step().await? {
            Step::Head(h) if status < 200 => status = h.text(":status").parse().map_err(|_| unusable("an answer without a status"))?,
            Step::Head(_) => {}
            Step::Data => {
                body.extend_from_slice(r.take());
                if body.len() as u64 > MAX_META {
                    return Err(unusable("an endless answer"));
                }
            }
            Step::End if status >= 200 => return Ok((status, body)),
            Step::End => return Err(error(io::ErrorKind::ConnectionReset, "the other device gave no answer")),
        }
    }
}

/// The answer, once all is sent. While the other side still says that it gets our packets there is hope.
async fn wait_for_answer(conn: &Connection, reply: &mut JoinHandle<Answer>, limit: Duration) -> Answer {
    let (began, mut heard, mut acks) = (Instant::now(), Instant::now(), 0);
    loop {
        if let Ok(done) = timeout(Duration::from_secs(1), &mut *reply).await {
            return done.unwrap_or_else(|e| Err(unusable(e)));
        }
        let now = conn.stats().frame_rx.acks;
        if now != acks {
            (acks, heard) = (now, Instant::now());
        }
        if heard.elapsed() > SILENCE {
            return Err(tls::link_lost().into());
        } else if began.elapsed() > limit {
            return Err(timed_out(limit));
        }
    }
}

/// Send all of it. It goes as fast as the other side confirms what went before; only a standstill is an error.
async fn put(send: &mut SendStream, parts: &[&[u8]]) -> Result<()> {
    for part in parts {
        let mut left = *part;
        while !left.is_empty() {
            let n = timeout(SILENCE, send.write(left)).await.map_err(|_| tls::link_lost())?.map_err(unwritten)?;
            left = &left[n..];
        }
    }
    Ok(())
}

struct Open {
    endpoint: Endpoint,
    conn: Connection,
    /// Requests we broke off
    resets: u64,
}

/// Close a connection so that the other side hears of it: otherwise it holds the connection, and what came of
/// an upload, for minutes. That it is closed is said once, and again to every packet that still comes.
async fn goodbye(o: Open) {
    // A connection that is closed with something left to send and no room for it on the way never says so
    // (seen with quinn-proto 0.11.19). Once it is said that we broke off there is nothing left.
    let began = Instant::now();
    while o.conn.stats().frame_tx.reset_stream < o.resets && o.conn.close_reason().is_none() && began.elapsed() < GOODBYE {
        sleep(Duration::from_millis(2)).await;
    }
    o.conn.close(NO_ERROR, b"");
    let _ = timeout(GOODBYE, o.endpoint.wait_idle()).await;
}

/// The way to a receiver over HTTP/3, on a connection that is kept between requests
pub struct H3 {
    to: SocketAddrV6,
    timeout: Duration,
    stop: Arc<Stop>,
    stopped: Arc<Notify>,
    rt: Option<Runtime>,
    open: Option<Open>,
    /// Connections that are being closed: see `goodbye`
    closing: Vec<JoinHandle<()>>,
}

impl H3 {
    pub fn new(to: SocketAddrV6, timeout: Duration) -> H3 {
        let (stop, stopped) = (Arc::new(Stop::default()), Arc::new(Notify::new()));
        let wake = stopped.clone();
        let _ = stop.by(move || wake.notify_one());
        H3 { to, timeout, stop, stopped, rt: None, open: None, closing: Vec::new() }
    }

    /// For another thread: ends the request in progress, and no further one starts.
    pub fn stop(&self) -> Arc<Stop> {
        self.stop.clone()
    }

    /// Do this, unless another thread stops us
    fn run<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        if self.stop.is_set() {
            return Err(Error::Cancelled);
        }
        match self.rt.as_ref().expect("open() made it").block_on(async { first(self.stopped.notified(), work).await }) {
            Either::Left(()) => Err(Error::Cancelled),
            Either::Right(result) => result,
        }
    }

    fn open(&mut self) -> Result<Connection> {
        if let Some(o) = &self.open {
            return Ok(o.conn.clone());
        }
        static CONFIG: OnceLock<ClientConfig> = OnceLock::new();
        let config = match CONFIG.get() {
            Some(c) => c.clone(),
            None => {
                let mut tls = (*tls::client_config()?).clone();
                tls.alpn_protocols = vec![b"h3".to_vec()];
                tls.enable_sni = true;
                let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).map_err(unusable)?));
                config.transport_config(transport(CONNECTION_WINDOW));
                CONFIG.get_or_init(|| config).clone()
            }
        };
        if self.rt.is_none() {
            self.rt = Some(runtime()?);
        }
        let rt = self.rt.as_ref().expect("made above");
        let endpoint = endpoint(rt, SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0), None)?;
        let (began, within) = (Instant::now(), self.timeout.min(CONNECT));
        let conn = self.run(async {
            let conn = timeout(within, endpoint.connect_with(config, self.to.into(), "aurora").map_err(unusable)?);
            let conn = conn.await.map_err(|_| timed_out(within))?.map_err(lost)?;
            greet(&conn);
            Ok(conn)
        })?;
        log::info!("HTTP/3 connected to port {} after {:.2} s", self.to.port(), began.elapsed().as_secs_f64());
        self.open = Some(Open { endpoint, conn: conn.clone(), resets: 0 });
        Ok(conn)
    }

    fn head(&self, path: &str, headers: &[(&str, &str)]) -> Vec<u8> {
        let to = format!("[{}]:{}", self.to.ip(), self.to.port());
        let mut fields = vec![(":method", "POST"), (":scheme", "https"), (":authority", &*to), (":path", path)];
        let names: Vec<String> = headers.iter().map(|(name, _)| name.to_ascii_lowercase()).collect();
        // Of the connection, which HTTP/3 has no such headers for
        fields.extend(names.iter().zip(headers).filter(|(name, _)| *name != "connection").map(|(name, (_, value))| (&**name, *value)));
        let mut out = Vec::new();
        h3::put_frame(&mut out, h3::HEADERS, &h3::encode(&fields));
        out
    }

    fn settled<T>(&mut self, result: Result<T>) -> Result<T> {
        if result.is_err() {
            self.close();
            if self.stop.is_set() {
                return Err(Error::Cancelled);
            }
        }
        result
    }

    fn send_archive(&mut self, head: &[u8], frames: &mut Frames, sent: &mut dyn FnMut(usize), stall: Duration, wire: &mut u64) -> Answer {
        let conn = self.open()?;
        let (mut send, recv) = self.run(async { conn.open_bi().await.map_err(lost) })?;
        let mut reply = self.rt.as_ref().expect("open() made it").spawn(read_answer(Reader::new(recv)));
        // An answer that comes before the end is a refusal: there is no use in sending on
        let mut early = None;
        let mut go = |parts: &[&[u8]]| -> Result<bool> {
            match self.run(async { Ok(first(&mut reply, put(&mut send, parts)).await) })? {
                Either::Left(done) => early = Some(done.unwrap_or_else(|e| Err(unusable(e)))),
                Either::Right(done) => done?,
            }
            Ok(early.is_none())
        };
        let result = (|| {
            let mut on = go(&[head])?;
            while on && let Some((frame, raw)) = frames.next_frame()? {
                let mut begin = Vec::new();
                h3::put_number(&mut begin, h3::DATA);
                h3::put_number(&mut begin, frame.len() as u64);
                on = go(&[&begin, frame])?;
                *wire += frame.len() as u64;
                sent(raw);
            }
            Ok(())
        })();
        if let Some(answer) = early {
            self.break_off(send);
            return answer;
        }
        match result {
            Ok(()) => {
                let _ = send.finish();
                self.run(wait_for_answer(&conn, &mut reply, stall))
            }
            // It may have refused in the middle and hung up: its answer may still be there to read
            Err(e) if closed(&e) && !self.stop.is_set() => {
                let answer = self.run(async { Ok(timeout(Duration::from_secs(2), &mut reply).await) })?;
                if let Ok(Ok(Ok(answer))) = answer { Ok(answer) } else { Err(e) }
            }
            Err(e) => {
                self.break_off(send);
                Err(e)
            }
        }
    }

    fn break_off(&mut self, mut send: SendStream) {
        if let (Ok(()), Some(o)) = (send.reset(CANCELLED), &mut self.open) {
            o.resets += 1;
        }
    }
}

impl Link for H3 {
    fn post(&mut self, path: &str, content_type: &str, body: &[u8], limit: Duration) -> Answer {
        let mut out = self.head(path, &[("content-type", content_type), ("user-agent", "AirDrop/1.0")]);
        h3::put_frame(&mut out, h3::DATA, body);
        let result = self.open().and_then(|conn| {
            self.run(async {
                let talk = async {
                    let (mut send, recv) = conn.open_bi().await.map_err(lost)?;
                    match send.write_all(&out).await {
                        Err(WriteError::Stopped(_)) => {} // it has answered already
                        other => other.map_err(unwritten)?,
                    }
                    let _ = send.finish();
                    read_answer(Reader::new(recv)).await
                };
                timeout(limit, talk).await.unwrap_or_else(|_| Err(timed_out(limit)))
            })
        });
        self.settled(result)
    }

    fn upload(&mut self, headers: &[(&str, &str)], frames: &mut Frames, sent: &mut dyn FnMut(usize), stall: Duration) -> Result<(u16, u64)> {
        let (head, mut wire) = (self.head("/Upload", headers), 0);
        let result = self.send_archive(&head, frames, sent, stall, &mut wire);
        match self.settled(result) {
            Ok((status, _)) => Ok((status, wire)),
            Err(e) if closed(&e) => {
                Err(error(io::ErrorKind::ConnectionReset, format!("the other device closed the connection after {:.1} MB", wire as f64 / 1e6)))
            }
            Err(e) => Err(e),
        }
    }

    fn close(&mut self) {
        if let (Some(o), Some(rt)) = (self.open.take(), &self.rt) {
            self.closing.push(rt.spawn(goodbye(o)));
        }
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }
}

impl Drop for H3 {
    fn drop(&mut self) {
        self.close();
        let (Some(rt), mut closing) = (self.rt.take(), std::mem::take(&mut self.closing)) else { return };
        let mut wait = move |rt: &Runtime, within| {
            let all = async {
                while let Some(one) = closing.last_mut() {
                    let _ = one.await;
                    closing.pop();
                }
            };
            rt.block_on(async { timeout(within, all).await.is_ok() })
        };
        // The program may end right after us; most of the time this is all it takes
        if wait(&rt, Duration::from_millis(100)) {
            return rt.shutdown_background();
        }
        thread::spawn(move || {
            wait(&rt, 2 * GOODBYE);
            rt.shutdown_background();
        });
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::http::Offer;
    use crate::upload::UploadGrants;

    struct Nobody(UploadGrants);

    impl Receiver for Nobody {
        fn dir(&self) -> PathBuf {
            std::env::temp_dir()
        }

        fn grants(&self) -> &UploadGrants {
            &self.0
        }

        fn received(&self, _: &str, _: &[PathBuf], _: &str) -> bool {
            false
        }
    }

    impl Host for Nobody {
        fn names(&self) -> (String, String) {
            Default::default()
        }

        fn ask(&self, _: &mut Offer, _: &mut dyn FnMut() -> bool) -> bool {
            false
        }
    }

    fn here(port: u16) -> SocketAddrV6 {
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0)
    }

    fn server() -> Server {
        Server::start(here(0), &Cert::make("test").unwrap(), Arc::new(Nobody(UploadGrants::new(Duration::ZERO)))).unwrap()
    }

    /// Somebody who talks to it as they like
    fn stranger(rt: &Runtime, how: TransportConfig) -> Endpoint {
        let mut tls = (*tls::client_config().unwrap()).clone();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        config.transport_config(Arc::new(how));
        let mut endpoint = endpoint(rt, here(0), None).unwrap();
        endpoint.set_default_client_config(config);
        endpoint
    }

    fn head(path: &str) -> Vec<u8> {
        let mut out = Vec::new();
        h3::put_frame(&mut out, h3::HEADERS, &h3::encode(&[(":method", "POST"), (":scheme", "https"), (":authority", "x"), (":path", path)]));
        out
    }

    /// All the connections one device may have wait for it to take our answer. It gets another one.
    #[test]
    fn nobody_takes_the_answers() {
        let (server, rt) = (server(), runtime().unwrap());
        let mut nothing = TransportConfig::default();
        nothing.stream_receive_window(0u32.into());
        let stranger = stranger(&rt, nothing);
        let connect = || stranger.connect(here(server.port()).into(), "aurora").unwrap();
        rt.block_on(async {
            let mut open = Vec::new();
            for _ in 0..12 {
                let conn = connect().await.unwrap();
                let (mut send, recv) = conn.open_bi().await.unwrap();
                send.write_all(&head("/Discover")).await.unwrap();
                send.finish().unwrap();
                open.push((conn, send, recv));
            }
            sleep(Duration::from_millis(500)).await;
            assert!(open.iter().all(|(conn, ..)| conn.close_reason().is_none()));
            connect().await.expect("a place");
        });
    }

    /// A phone that vanishes without a word is gone after a while. One that is there and says nothing is not.
    #[test]
    fn who_is_still_there() {
        let (rt, theirs, others) = (runtime().unwrap(), runtime().unwrap(), runtime().unwrap());
        let ours = endpoint(&rt, here(0), Some(server_config(&Cert::make("test").unwrap()).unwrap())).unwrap();
        let to = ours.local_addr().unwrap();
        let quiet = || {
            let mut how = TransportConfig::default();
            how.max_idle_timeout(None);
            how
        };
        let (gone, silent) = (stranger(&theirs, quiet()), stranger(&others, quiet()));
        let mut open = Vec::new();
        for (far, from) in [(&theirs, &gone), (&others, &silent)] {
            let from = from.clone();
            let there = far.spawn(async move { from.connect(to, "aurora").unwrap().await.unwrap() });
            let here = rt.block_on(async { ours.accept().await.unwrap().await.unwrap() });
            open.push((here, rt.block_on(there).unwrap()));
        }
        theirs.shutdown_background(); // no packet goes out any more, not even a goodbye
        let began = Instant::now();
        let end = rt.block_on(async { timeout(3 * GONE, open[0].0.closed()).await }).expect("still held");
        assert!(matches!(end, ConnectionError::TimedOut), "{end}");
        assert!(began.elapsed() >= GONE / 2);
        rt.block_on(async { sleep(GONE.saturating_sub(began.elapsed()) + 2 * ALIVE).await });
        assert!(open[1].0.close_reason().is_none() && open[1].1.close_reason().is_none());
    }

    /// Nobody holds a connection for ever that they do not use.
    #[test]
    fn one_that_nobody_uses() {
        let (server, rt) = (server(), runtime().unwrap());
        let mut alive = TransportConfig::default();
        alive.keep_alive_interval(Some(ALIVE));
        let stranger = stranger(&rt, alive);
        rt.block_on(async {
            let conn = stranger.connect(here(server.port()).into(), "aurora").unwrap().await.unwrap();
            let (mut send, recv) = conn.open_bi().await.unwrap();
            send.write_all(&head("/Discover")).await.unwrap();
            send.finish().unwrap();
            read_answer(Reader::new(recv)).await.unwrap();
            let began = Instant::now();
            let end = timeout(2 * UNUSED, conn.closed()).await.expect("still held");
            assert!(matches!(end, ConnectionError::ApplicationClosed(_)), "{end}");
            assert!(began.elapsed() > UNUSED / 2);
        });
    }

    /// Without a yes nobody has us keep a request that does not go on, nor one with an endless head.
    #[test]
    fn requests_that_stand_still() {
        let (server, rt) = (server(), runtime().unwrap());
        let stranger = stranger(&rt, TransportConfig::default());
        let mut endless = Vec::new();
        h3::put_number(&mut endless, h3::HEADERS);
        h3::put_number(&mut endless, h3::MAX_HEAD + 1);
        rt.block_on(async {
            let conn = stranger.connect(here(server.port()).into(), "aurora").unwrap().await.unwrap();
            let answer = async |data: &[u8]| {
                let (mut send, recv) = conn.open_bi().await.unwrap();
                send.write_all(data).await.unwrap();
                timeout(Duration::from_secs(5), read_answer(Reader::new(recv))).await.expect("still held").map(|(status, _)| status).ok()
            };
            let (upload, half) = (head("/Upload"), head("/Ask"));
            assert_eq!(answer(&upload).await, Some(400));
            assert_eq!(answer(&half[..half.len() / 2]).await, None);
            let began = Instant::now();
            assert_eq!(answer(&endless).await, None);
            assert!(began.elapsed() < HEAD_TIME / 2, "it waits for the rest of it");
        });
    }

    /// Datagrams are nothing we asked for: they are thrown away as they come.
    #[test]
    fn nobody_keeps_datagrams() {
        let (rt, config) = (runtime().unwrap(), server_config(&Cert::make("test").unwrap()).unwrap());
        let (ours, stranger) = (endpoint(&rt, here(0), Some(config)).unwrap(), stranger(&rt, TransportConfig::default()));
        rt.block_on(async {
            let to = ours.local_addr().unwrap();
            let here = tokio::spawn(async move { ours.accept().await.unwrap().await.unwrap() });
            let there = stranger.connect(to, "aurora").unwrap().await.unwrap();
            let here = here.await.unwrap();
            greet(&here);
            for _ in 0..20 {
                there.send_datagram(b"x"[..].into()).unwrap();
            }
            while here.stats().frame_rx.datagram < 20 {
                sleep(Duration::from_millis(10)).await;
            }
            sleep(Duration::from_millis(100)).await;
            assert!(timeout(Duration::from_millis(100), here.read_datagram()).await.is_err(), "one is still there");
        });
    }
}
