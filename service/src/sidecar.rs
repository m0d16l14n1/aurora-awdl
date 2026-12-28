// SPDX-License-Identifier: GPL-2.0-only
//! A second display on an iPad, or on anything with a browser: the desktop makes a virtual monitor
//! (`portal`), a program turns it into pictures (`capture`), and `DisplayServer` shows them on a page and
//! moves the pointer here as the page says (`input`). One link pairs one device with one display.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6, TcpListener, UdpSocket};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::dns::{self, COMPANION_SERVICE, DISPLAY_SERVICE};
use crate::link::{INTERFACE, Interface, Link, Neighbors, look};
use crate::mdns::{self, Mdns, ServiceRecord};
use crate::program::on_path;
use crate::util::{Lock, computer_name, sha256, token_hex};
use crate::web::{Answered, Fault, Request, host_of};
use crate::{Error, Result, names, serve, sock, web};

mod capture;
mod input;
mod portal;

use capture::{How, Hub, Plan, Wanted};
use input::{Input, Pointer, Tablet, Touch};
use portal::{Ask, Portal};

pub const PORT: u16 = 8775;
const PAGE: &[u8] = include_bytes!("sidecar/client.html");
/// What the page sends in one go
const MAX_BODY: u64 = 64 << 10;
const MAX_INPUTS: usize = 512;
/// What the socket holds that is not sent yet. The picture is chosen when there is less, so that a slow link
/// skips pictures instead of showing old ones.
const UNSENT: u32 = 64 << 10;
/// How long a page that takes nothing may go on
const PATIENCE: Duration = Duration::from_secs(60);
/// For the user to say yes to the second monitor
const PROMPT: Duration = Duration::from_secs(30);
const COOKIE: &str = "aurora_disp";
/// The page says something every four seconds for as long as somebody can see it
const GONE: Duration = Duration::from_secs(12);
/// Why there is no display after all, when the desktop had one to give
pub const NO_PICTURE: &str = "no picture came from the desktop. Is GStreamer's plugin for PipeWire installed?";

/// Devices of the user's own on AWDL, and displays like this one
pub fn discover(ifname: &str, time: Duration) -> Result<Vec<ServiceRecord>> {
    look(&Link::new(ifname).ready()?, &[COMPANION_SERVICE, DISPLAY_SERVICE], time)
}

/// Where the pictures come from
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Source {
    /// The first of the others that works here
    #[default]
    Auto,
    /// A virtual monitor
    Portal,
    /// A stream that is there already
    Pipewire,
    /// The screen itself, under X11
    X11,
    Test,
}

const SOURCES: [(&str, Source); 5] =
    [("auto", Source::Auto), ("portal", Source::Portal), ("pipewire", Source::Pipewire), ("x11", Source::X11), ("test", Source::Test)];

impl FromStr for Source {
    type Err = Error;

    fn from_str(name: &str) -> Result<Source> {
        SOURCES.iter().find(|(n, _)| *n == name).map(|(_, source)| *source).ok_or_else(|| {
            Error::bad(format!("{name} is no source of pictures: there are {}", SOURCES.map(|(n, _)| n).join(", ")))
        })
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(SOURCES.iter().find(|(_, s)| s == self).map_or("", |(n, _)| n))
    }
}

pub struct Options {
    pub ifname: String,
    /// What others see it as. Empty: the name of this computer.
    pub name: String,
    /// Another one is taken if this is not free
    pub port: u16,
    pub source: Source,
    /// Of the picture, where the desktop does not decide that
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub quality: u32,
    /// For `Source::Pipewire`
    pub node: Option<String>,
    /// The other device moves the pointer here
    pub input: bool,
    /// Only who has the link gets in, and only one
    pub auth: bool,
    /// Called once, from another thread, when the picture ended by itself: the user ended it on the desktop,
    /// for example. The server is still to be stopped.
    pub on_end: Option<Box<dyn Fn() + Send>>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            ifname: INTERFACE.into(), name: String::new(), port: PORT, source: Source::Auto, width: 1600, height: 1000, fps: 30, quality: 80,
            node: None, input: true, auth: true, on_end: None,
        }
    }
}

/// Until it is stopped or dropped
pub struct DisplayServer {
    show: Arc<Show>,
    urls: Vec<String>,
    server: Option<web::Server>,
    mdns: Option<Mdns>,
    capture: Option<JoinHandle<()>>,
}

impl DisplayServer {
    /// An error if there is no display to show. Then nothing is left running.
    pub fn start(mut o: Options) -> Result<DisplayServer> {
        let wanted = Wanted { source: o.source, width: o.width, height: o.height, fps: o.fps, quality: o.quality, node: o.node.take() }.within_limits();
        if o.name.is_empty() {
            o.name = computer_name();
        }
        // The port first: to ask the user for a display that then cannot start would be pointless
        let listener = listen(o.port)?;
        let hub = Arc::new(Hub::default());
        let portal = share(&wanted, o.input, &hub)?;
        let tablet = (o.input && portal.is_none() && o.source != Source::Test).then(|| Tablet::open("Aurora AWDL Display")).and_then(|t| {
            t.inspect_err(|e| log::info!("The other device cannot move the pointer here: {e}")).ok()
        });
        (o.width, o.height) = portal.as_ref().map_or((wanted.width, wanted.height), |p| p.portal.size);
        o.fps = wanted.fps;
        Self::serve(o, listener, hub, portal, tablet.map(|t| Box::new(t) as _), move |show| match &show.portal {
            Some(shared) => show.hub.capture(&wanted, true, || shared.plan(&wanted)),
            None => show.hub.capture(&wanted, false, || Some(wanted.plan())),
        })
    }

    /// `capture` brings the pictures, on a thread of its own, until it is over
    fn serve(o: Options, listener: TcpListener, hub: Arc<Hub>, portal: Option<Shared>, tablet: Option<Box<dyn Pointer>>,
             capture: impl FnOnce(&Show) + Send + 'static) -> Result<DisplayServer> {
        let show = Arc::new(Show {
            name: o.name, size: (o.width, o.height), fps: o.fps, input: o.input, auth: o.auth.then(|| (token_hex(24), token_hex(32))),
            paired: Mutex::new(false), hand: Mutex::default(), portal, tablet, hub,
        });
        let port = listener.local_addr()?.port();
        let mut display = DisplayServer { show: show.clone(), urls: Vec::new(), server: None, mdns: None, capture: None };
        let answers = show.clone();
        display.server = Some(web::Server::start("display-http", listener, move |r| answers.answer(r))?);

        let on = Link::new(&o.ifname).ready().inspect_err(|e| log::info!("The display is not on AWDL: {e}")).ok();
        let lan = lan();
        let mut at: Vec<SocketAddr> = lan.map(|ip| (ip, port).into()).into_iter().collect();
        at.extend(on.as_ref().map(|on| SocketAddr::from(SocketAddrV6::new(on.ipv6, port, 0, on.index))));
        if at.is_empty() {
            at.push((Ipv4Addr::LOCALHOST, port).into());
        }
        let path = show.auth.as_ref().map_or("/".into(), |(token, _)| format!("/pair/{token}"));
        display.urls = at.iter().map(|at| format!("http://{}{path}", host_of(at))).collect();
        display.mdns = on.and_then(|on| show.tell(&on, port, lan).inspect_err(|e| log::info!("The display is not announced: {e}")).ok());

        let on_end = o.on_end;
        let run = move || {
            capture(&show);
            if let Some(on_end) = on_end && !show.hub.stopped() {
                on_end();
            }
        };
        display.capture = Some(thread::Builder::new().name("display-capture".into()).spawn(run)?);
        Ok(display)
    }

    /// Where to open it: on this network, then on AWDL. The first device that does has it for itself.
    pub fn urls(&self) -> &[String] {
        &self.urls
    }

    /// Where the pictures come from; empty before the first one
    pub fn backend(&self) -> &'static str {
        self.show.hub.backend()
    }

    /// No more pictures will come
    pub fn over(&self) -> bool {
        self.show.hub.over()
    }

    /// There was a picture at least once
    pub fn showed(&self) -> bool {
        self.show.hub.any()
    }

    pub fn stop(&mut self) {
        self.show.hub.stop(); // ends the streams, too
        self.mdns = None;
        self.server = None;
        if let Some(shared) = &self.show.portal {
            shared.portal.close();
        }
        // Not when `on_end` stops us, from that very thread
        if let Some(capture) = self.capture.take().filter(|c| c.thread().id() != thread::current().id()) {
            let _ = capture.join();
        }
    }
}

impl Drop for DisplayServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// On every address, IPv4 and IPv6
fn listen(port: u16) -> Result<TcpListener> {
    Ok(serve::listen_near(SocketAddr::from(([0u16; 8], port)), |sock| {
        let _ = sock.set_only_v6(false);
    })?)
}

/// The address others on this network see
fn lan() -> Option<Ipv4Addr> {
    // Where most packets would leave from. None is sent for it.
    let routed = || {
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        sock.connect((Ipv4Addr::new(192, 0, 2, 1), 80)).ok()?;
        match sock.local_addr().ok()?.ip() {
            IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
            _ => None,
        }
    };
    let real = |name: &str| std::path::Path::new("/sys/class/net").join(name).join("device").exists();
    seen_by_others(routed(), &networks().into_iter().map(|(name, ip)| (ip, real(&name))).collect::<Vec<_>>())
}

/// A VPN may take all that leaves, but nobody nearby can reach its address: then it is the one on a network
/// with others in it, and before all on one that is no program's (true).
fn seen_by_others(routed: Option<Ipv4Addr>, networks: &[(Ipv4Addr, bool)]) -> Option<Ipv4Addr> {
    let on_network = routed.filter(|ip| networks.iter().any(|(on, _)| on == ip));
    on_network.or_else(|| networks.iter().min_by_key(|(_, real)| !real).map(|(ip, _)| *ip)).or(routed)
}

/// The networks we are in with others: the interface, and our address there
pub(crate) fn networks() -> Vec<(String, Ipv4Addr)> {
    const WANTED: libc::c_int = libc::IFF_UP | libc::IFF_RUNNING | libc::IFF_BROADCAST;
    let (mut out, mut list) = (Vec::new(), std::ptr::null_mut());
    // SAFETY: the list is good until freeifaddrs, and what it points to is only read before that. An address
    // of the family AF_INET is a sockaddr_in.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return out;
        }
        let mut next = list.cast_const();
        while let Some(on) = next.as_ref() {
            if on.ifa_flags as libc::c_int & (WANTED | libc::IFF_POINTOPOINT) == WANTED
                && on.ifa_addr.as_ref().is_some_and(|a| libc::c_int::from(a.sa_family) == libc::AF_INET)
            {
                let ip = Ipv4Addr::from(u32::from_be((*on.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr));
                out.push((std::ffi::CStr::from_ptr(on.ifa_name).to_string_lossy().into_owned(), ip));
            }
            next = on.ifa_next;
        }
        libc::freeifaddrs(list);
    }
    out
}

// ------------------------------------------------------------------------------------------ what is shown

/// A monitor the user agreed to share, and what turns it into pictures
struct Shared {
    portal: Portal,
    gst: std::path::PathBuf,
}

impl Shared {
    fn plan(&self, wanted: &Wanted) -> Option<Plan> {
        let remote = self.portal.remote()?;
        Some(Plan { name: "portal-pipewire", how: How::Program(wanted.from_portal(&self.gst, remote, self.portal.node)) })
    }
}

/// Ask the user for a second monitor, if this desktop can have one. After a no there is no other way: that
/// would show the real screen.
fn share(wanted: &Wanted, pointer: bool, hub: &Arc<Hub>) -> Result<Option<Shared>> {
    if !matches!(wanted.source, Source::Auto | Source::Portal) {
        return Ok(None);
    }
    let gst = on_path("gst-launch-1.0");
    let ask = Ask { bus: None, pointer, size: (wanted.width, wanted.height), patience: PROMPT };
    let hub = Arc::downgrade(hub);
    let on_close = move || if let Some(hub) = hub.upgrade() { hub.interrupt() };
    let portal = match gst {
        Some(gst) => Portal::open(&ask, on_close)?.map(|portal| Shared { portal, gst }),
        None if wanted.source == Source::Auto => None,
        None => return Err(Error::bad("A second monitor needs gst-launch-1.0, which is a part of GStreamer")),
    };
    if portal.is_none() && wanted.source == Source::Portal {
        return Err(Error::bad("This desktop has no screen sharing portal with virtual monitors"));
    }
    Ok(portal)
}

/// What we know of the finger on the other device
#[derive(Default)]
struct Hand {
    /// It holds the left button down, and the right one
    down: [bool; 2],
    /// Streams of pictures it has open
    streams: usize,
    heard: Option<Instant>,
}

struct Show {
    name: String,
    size: (u32, u32),
    fps: u32,
    input: bool,
    /// What the link has, and what the device that opened it has from then on. None: anybody gets in.
    auth: Option<(String, String)>,
    paired: Mutex<bool>,
    hand: Mutex<Hand>,
    portal: Option<Shared>,
    tablet: Option<Box<dyn Pointer>>,
    hub: Arc<Hub>,
}

/// Without telling by the time it takes how much of it was right
fn same(given: &str, secret: &str) -> bool {
    sha256(given.as_bytes()) == sha256(secret.as_bytes())
}

impl Show {
    fn tell(&self, on: &Interface, port: u16, lan: Option<Ipv4Addr>) -> Result<Mdns> {
        let mdns = Mdns::start(mdns::Core::new(&on.name, &[], Duration::from_secs(5)), on.index, Arc::new(Neighbors::start(on)))?;
        let txt = [("w", self.size.0.to_string()), ("h", self.size.1.to_string()), ("fps", self.fps.to_string()), ("v", "1".into()),
                   ("auth", u8::from(self.auth.is_some()).to_string())];
        mdns.publish(dns::Service {
            service_type: DISPLAY_SERVICE.into(), instance: dns::escape_label(&dns::instance_label(&self.name)),
            host: format!("{}.local.", names::dns_label(&self.name)), ipv6: on.ipv6, ipv4: lan, port,
            txt: txt.map(|(k, v)| (k.into(), v.as_str().into())).into(), quic: None,
        })?;
        mdns.burst(3, Duration::from_millis(200));
        Ok(mdns)
    }

    fn pointer(&self) -> Option<&dyn Pointer> {
        match &self.portal {
            _ if !self.input => None,
            Some(shared) => shared.portal.is_open().then_some(&shared.portal),
            None => self.tablet.as_deref(),
        }
    }

    /// Is it the device this display is paired with?
    fn knows(&self, r: &Request) -> bool {
        let Some((_, secret)) = &self.auth else { return true };
        r.headers.text("Cookie").split(';').filter_map(|c| c.trim().split_once('=')).any(|(name, value)| name == COOKIE && same(value, secret))
    }

    fn answer(&self, r: &mut Request) -> Answered {
        const NO: Answered = Err(Fault::Status(403));
        if self.hub.stopped() {
            return NO;
        }
        if r.method == "GET" && let Some(given) = r.path.strip_prefix("/pair/") && let Some((token, secret)) = &self.auth {
            {
                let mut paired = self.paired.hold();
                if !same(given, token) || (*paired && !self.knows(r)) {
                    return NO;
                }
                *paired = true;
            }
            return r.answer(302, &[("Set-Cookie", &format!("{COOKIE}={secret}; Path=/; HttpOnly; SameSite=Strict")), ("Location", "/")], b"");
        }
        if !self.knows(r) {
            return NO;
        }
        self.hand.hold().heard = Some(Instant::now());
        match (&*r.method, &*r.path) {
            ("GET", "/") => {
                self.let_go(); // a new page knows nothing of what the one before it held down
                r.answer(200, &[("Content-Type", "text/html; charset=utf-8")], PAGE)
            }
            ("GET", "/info") => r.answer(200, &[("Content-Type", "application/json")], self.info().to_string().as_bytes()),
            ("GET", "/stream.mjpg") => self.stream(r),
            ("POST", "/input") => self.take(r),
            _ => Err(Fault::Status(404)),
        }
    }

    fn info(&self) -> Value {
        json!({
            "name": self.name, "width": self.size.0, "height": self.size.1, "fps": self.fps, "backend": self.hub.backend(),
            "input": self.pointer().is_some(), "paired": *self.paired.hold(), "over": self.hub.over(),
        })
    }

    fn stream(&self, r: &mut Request) -> Answered {
        let _ = socket2::SockRef::from(r.sock()).set_tcp_notsent_lowat(UNSENT);
        r.begin(200, &[("Cache-Control", "no-store, no-cache, must-revalidate"), ("Content-Type", "multipart/x-mixed-replace; boundary=auroraframe")])?;
        r.write(&[b"--auroraframe\r\n"])?;
        self.hand.hold().streams += 1;
        let _open = Open(self);
        let (mut number, mut taken) = (0, Instant::now());
        while !self.hub.over() {
            if self.hand.hold().heard.is_some_and(|at| at.elapsed() > GONE) {
                self.let_go();
            }
            if !sock::writable(r.sock(), Duration::from_secs(5), &|| r.stopped())? {
                if r.stopped() || taken.elapsed() > PATIENCE {
                    break;
                }
                continue;
            }
            taken = Instant::now();
            let Some((new, picture)) = self.hub.latest(number, Duration::from_secs(2)) else { continue };
            number = new;
            let head = format!("Content-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n", picture.len());
            // With the boundary behind it, or the browser holds the picture back until the next one
            r.write(&[head.as_bytes(), &picture, b"\r\n--auroraframe\r\n"])?;
        }
        Ok(())
    }

    fn take(&self, r: &mut Request) -> Answered {
        let body = r.body(MAX_BODY)?;
        let sent = if body.is_empty() { Value::Array(vec![]) } else { serde_json::from_slice(&body).map_err(|_| Fault::Status(400))? };
        let inputs = match sent {
            Value::Array(all) if all.len() <= MAX_INPUTS => all,
            Value::Object(_) => vec![sent],
            _ => return Err(Fault::Status(400)),
        };
        if let Some(pointer) = self.pointer() {
            let mut hand = self.hand.hold();
            for input in inputs.iter().filter_map(Input::read) {
                let Some(input) = hand.does(input) else { continue };
                if !pointer.apply(input) {
                    break;
                }
            }
        }
        r.answer(204, &[], b"")
    }

    /// The other device may go away in the middle of a drag: nobody is left there to end it.
    fn let_go(&self) {
        let mut hand = self.hand.hold();
        for right in [false, true] {
            if std::mem::take(&mut hand.down[usize::from(right)]) && let Some(pointer) = self.pointer() {
                log::info!("Nobody holds the button down any more: let go");
                pointer.apply(Input::Button { right, down: false });
            }
        }
    }
}

impl Hand {
    /// What is left of an input: the page may tell twice that it let go.
    fn does(&mut self, input: Input) -> Option<Input> {
        let (right, down) = match input {
            Input::Button { right, down } => (right, down),
            Input::Point { what, right, .. } if what != Touch::Move => (right, what == Touch::Down),
            _ => return Some(input),
        };
        let before = std::mem::replace(&mut self.down[usize::from(right)], down);
        match input {
            _ if before || down => Some(input),
            Input::Point { x, y, right, .. } => Some(Input::Point { what: Touch::Move, x, y, right }),
            _ => None,
        }
    }
}

/// A stream of pictures that is open
struct Open<'a>(&'a Show);

impl Drop for Open<'_> {
    fn drop(&mut self) {
        let last = {
            let mut hand = self.0.hand.hold();
            hand.streams -= 1;
            hand.streams == 0
        };
        if last {
            self.0.let_go();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::time::Instant;

    use super::*;
    use crate::util::Event;
    use crate::web::Client;

    struct Finger(Mutex<Sender<Input>>);

    impl Pointer for Finger {
        fn apply(&self, input: Input) -> bool {
            self.0.hold().send(input).is_ok()
        }
    }

    struct Test {
        display: DisplayServer,
        hub: Arc<Hub>,
        cookie: String,
        inputs: Receiver<Input>,
        ended: Receiver<()>,
        end: Arc<Event>,
    }

    /// A display whose pictures come from the test
    fn display(change: impl FnOnce(&mut Options)) -> Test {
        let (hub, end, (send, inputs), (on_end, ended)) = (Arc::new(Hub::default()), Arc::new(Event::default()), channel(), channel());
        let on_end = Some(Box::new(move || on_end.send(()).unwrap()) as _);
        let mut o = Options { ifname: "none".into(), name: "Test".into(), port: 0, on_end, ..Options::default() };
        change(&mut o);
        let (listener, wait) = (listen(o.port).unwrap(), end.clone());
        let capture = move |show: &Show| {
            while !show.hub.stopped() && !wait.wait(Duration::from_millis(10)) {}
            show.hub.end();
        };
        let display = DisplayServer::serve(o, listener, hub.clone(), None, Some(Box::new(Finger(Mutex::new(send)))), capture).unwrap();
        let cookie = display.show.auth.as_ref().map_or(String::new(), |(_, secret)| format!("other=1; {COOKIE}={secret}"));
        Test { display, hub, cookie, inputs, ended, end }
    }

    impl Test {
        fn addr(&self) -> SocketAddr {
            (Ipv4Addr::LOCALHOST, self.display.server.as_ref().unwrap().port()).into()
        }

        fn ask(&self, method: &str, path: &str, cookie: &str, body: &[u8]) -> (u16, Vec<u8>) {
            Client::new(vec![self.addr()], Duration::from_secs(5)).request(method, path, &[("Cookie", cookie)], body).unwrap()
        }

        /// The pictures, as a browser takes them; `room`: what the socket buffers of it
        fn stream(&self, room: Option<usize>) -> TcpStream {
            let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
            if let Some(room) = room {
                sock.set_recv_buffer_size(room).unwrap();
            }
            sock.connect(&self.addr().into()).unwrap();
            let mut sock = TcpStream::from(sock);
            sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            write!(sock, "GET /stream.mjpg?t=1 HTTP/1.1\r\nHost: x\r\nCookie: {}\r\n\r\n", self.cookie).unwrap();
            sock
        }
    }

    fn picture(of: &[u8]) -> Vec<u8> {
        [b"\xff\xd8", of, b"\xff\xd9"].concat()
    }

    /// Everything until it ends with that
    fn until(sock: &mut TcpStream, end: &[u8]) -> Vec<u8> {
        let (mut got, mut piece) = (Vec::new(), [0; 4096]);
        while !got.ends_with(end) {
            let n = sock.read(&mut piece).unwrap();
            assert!(n > 0, "it ended: {}", String::from_utf8_lossy(&got));
            got.extend_from_slice(&piece[..n]);
        }
        got
    }

    #[test]
    fn one_link_for_one_device() {
        let test = display(|_| {});
        let url = &test.display.urls()[0];
        let path = &url[url.find("/pair/").unwrap()..];
        assert!(url.starts_with("http://") && path.len() == 6 + 48, "{url}");
        for (path, cookie) in [("/", ""), ("/info", "aurora_disp="), ("/stream.mjpg", "aurora_disp=x"), ("/pair/", ""), ("/pair/x", ""), ("/none", "")] {
            assert_eq!(test.ask("GET", path, cookie, b"").0, 403, "{path}");
        }
        assert_eq!(test.ask("POST", "/input", "", b"[{\"type\":\"btn\"}]").0, 403);
        let mut sock = TcpStream::connect(test.addr()).unwrap();
        write!(sock, "GET {path}?x=1 HTTP/1.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut answer = String::new();
        sock.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 302 ") && answer.contains("\r\nLocation: /\r\n"), "{answer}");
        let cookie = answer.split_once("Set-Cookie: ").unwrap().1.split_once("; Path=/; HttpOnly; SameSite=Strict\r\n").unwrap().0;
        assert!(test.cookie.ends_with(cookie));
        // The link is used up, but not for the device that has it
        assert_eq!((test.ask("GET", path, "", b"").0, test.ask("GET", path, cookie, b"").0), (403, 302));
        let (status, page) = test.ask("GET", "/?x", cookie, b"");
        assert!(status == 200 && page.starts_with(b"<!doctype html>") && page.ends_with(b"</html>\n"));
        let info: Value = serde_json::from_slice(&test.ask("GET", "/info", cookie, b"").1).unwrap();
        assert_eq!(info, json!({"name": "Test", "width": 1600, "height": 1000, "fps": 30, "backend": "", "input": true, "paired": true, "over": false}));
        assert_eq!((test.ask("GET", "/none", cookie, b"").0, test.ask("POST", "/", cookie, b"").0), (404, 404));
        assert!(test.inputs.try_recv().is_err());
    }

    #[test]
    fn without_a_link() {
        let test = display(|o| (o.auth, o.input) = (false, false));
        assert!(test.display.urls()[0].ends_with(&format!(":{}/", test.addr().port())));
        let info: Value = serde_json::from_slice(&test.ask("GET", "/info", "", b"").1).unwrap();
        assert_eq!((&info["input"], &info["paired"]), (&json!(false), &json!(false)));
        assert_eq!(test.ask("POST", "/input", "", b"{\"type\": \"btn\"}").0, 204);
        assert!(test.inputs.try_recv().is_err(), "the other device only looks");
    }

    #[test]
    fn a_whole_picture_with_its_end_mark_at_once() {
        let test = display(|_| {});
        let mut sock = test.stream(None);
        test.hub.publish(picture(b"only one"));
        let got = until(&mut sock, b"only one\xff\xd9\r\n--auroraframe\r\n"); // times out if the mark only comes with the next picture
        let text = String::from_utf8_lossy(&got);
        assert!(text.contains("multipart/x-mixed-replace; boundary=auroraframe\r\n") && text.contains("\r\n\r\n--auroraframe\r\nContent-Type: image/jpeg\r\nContent-Length: 12\r\n\r\n"), "{text}");
    }

    #[test]
    fn the_stream_ends_with_the_display() {
        let mut test = display(|_| {});
        let mut sock = test.stream(None);
        test.hub.publish(picture(b"last"));
        until(&mut sock, b"--auroraframe\r\n");
        let mut kept = Client::new(vec![test.addr()], Duration::from_secs(5));
        assert_eq!(kept.request("GET", "/info", &[("Cookie", &test.cookie)], b"").unwrap().0, 200);
        let began = Instant::now();
        test.display.stop();
        let mut rest = Vec::new();
        let _ = sock.read_to_end(&mut rest);
        assert!(rest.len() < 1000 && began.elapsed() < Duration::from_secs(1), "{} bytes in {:?}", rest.len(), began.elapsed());
        assert!(kept.request("GET", "/", &[("Cookie", &test.cookie)], b"").map_or(true, |(status, _)| status == 403));
        assert!(test.display.over() && test.ended.try_recv().is_err(), "nobody is told of what they did");
    }

    #[test]
    fn who_asked_for_it_hears_of_its_end() {
        let test = display(|_| {});
        test.end.set();
        test.ended.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(test.display.over());
        let info: Value = serde_json::from_slice(&test.ask("GET", "/info", &test.cookie, b"").1).unwrap();
        assert_eq!(info["over"], true, "the page can still ask");
    }

    /// 60 pictures of 100 KB in a second, into a link of some 2 MB/s: what arrives is still fresh.
    #[test]
    fn a_slow_link_skips_pictures() {
        let test = display(|_| {});
        let mut sock = test.stream(Some(65536));
        let (began, hub, done) = (Instant::now(), test.hub.clone(), Arc::new(Event::default()));
        let camera = done.clone();
        let camera = thread::spawn(move || while !camera.wait(Duration::from_millis(16)) {
            hub.publish(picture(&[format!("T{:.6};", began.elapsed().as_secs_f64()).as_bytes(), &[b'x'; 100_000]].concat()));
        });
        let (mut ages, mut buf, mut piece) = (Vec::new(), Vec::new(), [0; 20_000]);
        while began.elapsed() < Duration::from_secs(3) {
            let n = sock.read(&mut piece).unwrap();
            buf.extend_from_slice(&piece[..n]);
            thread::sleep(Duration::from_millis(10));
            while let Some(at) = buf.windows(2).position(|w| w == b"\xff\xd9") {
                let start = buf.windows(3).position(|w| w == b"\xff\xd8T").unwrap() + 3;
                let taken: f64 = std::str::from_utf8(&buf[start..start + 8]).unwrap().split(';').next().unwrap().parse().unwrap();
                ages.push(began.elapsed().as_secs_f64() - taken);
                buf.drain(..at + 2);
            }
        }
        done.set();
        camera.join().unwrap();
        ages.sort_by(f64::total_cmp);
        assert!(ages.len() > 10 && ages[ages.len() / 2] < 0.5, "pictures are old: {ages:?}");
    }

    #[test]
    fn what_the_other_device_does() {
        let test = display(|_| {});
        let post = |body: &[u8]| test.ask("POST", "/input", &test.cookie, body).0;
        assert_eq!(post(br#"[{"type": "btn"}, {"type": "what"}, 7, {"type": "wheel", "deltaY": -3, "x": NaN}]"#), 400);
        assert_eq!(post(br#"[{"type": "btn", "state": 1}, {"type": "what"}, 7, {"type": "wheel", "deltaY": -3}]"#), 204);
        assert_eq!(post(br#"{"type": "rel", "dx": 2}"#), 204);
        assert_eq!((post(b""), post(b"[]")), (204, 204));
        let got: Vec<Input> = test.inputs.try_iter().collect();
        assert_eq!(got, [Input::Button { right: false, down: true }, Input::Wheel(-1), Input::Relative { dx: 2.0, dy: 0.0 }]);
        let many = serde_json::to_vec(&vec![json!({}); MAX_INPUTS + 1]).unwrap();
        for body in [&b"\xff"[..], b"7", &[b'['; 60_000], &many] {
            assert_eq!(post(body), 400, "{:?}", &body[..1]);
        }
        assert_eq!(post(&vec![b' '; MAX_BODY as usize + 1]), 413);
    }

    /// It goes away in the middle of a drag, and may also tell twice that it let go.
    #[test]
    fn no_button_stays_down() {
        let test = display(|_| {});
        let post = |body: &[u8]| assert_eq!(test.ask("POST", "/input", &test.cookie, body).0, 204);
        let next = || test.inputs.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut sock = test.stream(None);
        test.hub.publish(picture(b"x"));
        until(&mut sock, b"--auroraframe\r\n");
        post(br#"[{"type": "down", "x": 1, "y": 1}, {"type": "btn", "button": 2, "state": 1}]"#);
        let point = |what| Input::Point { what, x: 1.0, y: 1.0, right: false };
        assert_eq!([next(), next()], [point(Touch::Down), Input::Button { right: true, down: true }]);
        drop(sock);
        // Whether anybody is there shows when something is sent
        let end = Instant::now() + Duration::from_secs(5);
        while test.display.show.hand.hold().streams > 0 && Instant::now() < end {
            test.hub.publish(picture(b"y"));
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!([next(), next()], [false, true].map(|right| Input::Button { right, down: false }));
        post(br#"[{"type": "up", "x": 1, "y": 1}, {"type": "btn", "button": 2, "state": 0}, {"type": "wheel", "deltaY": 1}]"#);
        assert_eq!([next(), next()], [point(Touch::Move), Input::Wheel(1)], "nothing is let go twice");
        assert!(test.inputs.try_recv().is_err());
    }

    /// The page is loaded again in the middle of a drag: the new one has its pictures, and knows of no button.
    #[test]
    fn a_new_page_holds_nothing() {
        let test = display(|_| {});
        let _pictures = [test.stream(None), test.stream(None)];
        assert_eq!(test.ask("POST", "/input", &test.cookie, br#"{"type": "btn", "state": 1}"#).0, 204);
        assert_eq!(test.ask("GET", "/", &test.cookie, b"").0, 200);
        let got: Vec<Input> = test.inputs.try_iter().collect();
        assert_eq!(got, [true, false].map(|down| Input::Button { right: false, down }));
    }

    #[test]
    fn an_address_others_can_reach() {
        let [vpn, wifi, docker, cable] = [[198, 18, 0, 1], [192, 168, 1, 7], [172, 17, 0, 1], [10, 0, 0, 7]].map(Ipv4Addr::from);
        let all = [(docker, false), (cable, true), (wifi, true)];
        assert_eq!(seen_by_others(Some(cable), &all), Some(cable), "the usual way out");
        assert!([cable, wifi].map(Some).contains(&seen_by_others(Some(vpn), &all)));
        assert_eq!(seen_by_others(None, &all[..1]), Some(docker));
        assert_eq!((seen_by_others(Some(vpn), &[]), seen_by_others(None, &[])), (Some(vpn), None));
        assert!(networks().iter().all(|(name, ip)| !name.is_empty() && !ip.is_loopback() && !ip.is_unspecified()));
    }

    #[test]
    fn a_taken_port() {
        let other = listen(0).unwrap();
        let port = other.local_addr().unwrap().port();
        let test = display(|o| o.port = port);
        assert_ne!(test.addr().port(), port);
        assert!(test.display.urls()[0].contains(&format!(":{}/pair/", test.addr().port())));
    }

    /// With a real program that takes the pictures, if there is one here
    #[test]
    fn a_test_picture() {
        let o = Options { ifname: "none".into(), port: 0, source: Source::Test, width: 320, height: 1, fps: 100, ..Options::default() };
        let mut display = DisplayServer::start(o).unwrap();
        assert_eq!((display.show.size, display.show.fps, display.show.name.is_empty(), display.show.pointer().is_none()), ((320, 64), 60, false, true));
        let (_, first) = display.show.hub.latest(0, Duration::from_secs(10)).expect("a picture");
        assert!(first.starts_with(b"\xff\xd8") && first.ends_with(b"\xff\xd9") && ["ffmpeg-test", "static-test"].contains(&display.backend()));
        display.stop();
        assert!(display.over() && display.show.hub.latest(0, Duration::from_secs(10)).is_none());
    }

    #[test]
    fn sources() {
        for (name, source) in SOURCES {
            assert_eq!((name.parse::<Source>().unwrap(), source.to_string().as_str()), (source, name));
        }
        assert!("tv".parse::<Source>().unwrap_err().to_string().contains("auto, portal, pipewire, x11, test"));
    }
}
