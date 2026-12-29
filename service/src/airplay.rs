// SPDX-License-Identifier: GPL-2.0-only
//! AirPlay: finding receivers (TVs, computers) on AWDL and on the other networks, showing photos and videos
//! on one, and being one for photos and links.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::archive::disk_space;
use crate::ble::AirPlayTarget;
use crate::bluez::Advertiser;
use crate::dns::{self, AIRPLAY_SERVICE, RAOP_SERVICE, Txt};
use crate::link::{Link, Neighbors, look, mac_text};
use crate::mdns::{self, Mdns, ServiceRecord};
use crate::plist::{Plist, dict};
use crate::user::User;
use crate::util::{Lock, token_hex};
use crate::web::{self, Answered, Fault, Request, escape, host_of, query_value};
use crate::{Error, Result, names, program, serve};

pub const PORT: u16 = 7000;
const ANSWER_TIME: Duration = Duration::from_secs(10);
const MAX_PHOTO: u64 = 128 << 20;
const MAX_COMMAND: u64 = 256 << 10;
/// What a photo has to leave free on the disk
const DISK_RESERVE: u64 = 512 << 20;
/// Shown as they are; anything else is played as a video
const PHOTOS: [&str; 7] = ["jpg", "jpeg", "png", "gif", "webp", "heic", "bmp"];

// ---------------------------------------------------------------------------------------- the receivers

/// A receiver somewhere near
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Target {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub ipv6: Option<Ipv6Addr>,
    pub ipv4: Option<Ipv4Addr>,
    /// Where it was heard; a link-local address means something only there
    pub ifname: String,
    pub txt: Txt,
}

impl From<ServiceRecord> for Target {
    fn from(r: ServiceRecord) -> Self {
        Target { name: r.instance, host: r.host_name, port: r.port, ipv6: r.ipv6, ipv4: r.ipv4, ifname: r.ifname, txt: r.txt }
    }
}

/// Where it can be reached
impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.ipv6, self.ipv4) {
            (Some(ip), _) if ip.is_unicast_link_local() && !self.ifname.is_empty() => write!(f, "[{ip}%{}]:{}", self.ifname, self.port),
            (Some(ip), _) => write!(f, "[{ip}]:{}", self.port),
            (None, Some(ip)) => write!(f, "{ip}:{}", self.port),
            (None, None) => write!(f, "{}:{}", self.host, self.port),
        }
    }
}

impl Target {
    /// What somebody typed: host, host:port, address%interface or [address%interface]:port
    pub fn parse(text: &str, ifname: &str) -> Result<Target> {
        let bad = || Error::bad(format!("{text} is not an address"));
        let (host, port) = match text.strip_prefix('[') {
            Some(rest) => {
                let (host, port) = rest.split_once(']').ok_or_else(bad)?;
                (host, port.strip_prefix(':').or(port.is_empty().then_some("")).ok_or_else(bad)?)
            }
            None if text.matches(':').count() == 1 => text.split_once(':').unwrap(),
            None => (text, ""),
        };
        let port = if port.is_empty() { PORT } else { port.parse().map_err(|_| bad())? };
        let (ip, zone) = host.split_once('%').unwrap_or((host, ""));
        let (ipv6, ipv4) = (ip.parse().ok(), ip.parse().ok());
        if ip.is_empty() || ip.contains(':') && ipv6.is_none() {
            return Err(bad());
        }
        let ifname = if ipv6.is_none() { "" } else if zone.is_empty() { ifname } else { zone };
        Ok(Target { name: ip.into(), host: ip.into(), port, ipv6, ipv4, ifname: ifname.into(), txt: Txt::new() })
    }

    fn told(&self, key: &str) -> &str {
        self.txt.get(key).map_or("", String::as_str)
    }

    pub fn model(&self) -> &str {
        self.told("model")
    }

    pub fn id(&self) -> &str {
        self.told("deviceid")
    }

    /// The same for one device, however it was found
    fn key(&self) -> (String, u16) {
        (if self.id().is_empty() { self.name.to_lowercase() } else { self.id().into() }, self.port)
    }

    /// Is this the one somebody means? A part of its name, or its address
    pub fn answers_to(&self, wanted: &str) -> bool {
        let ip = wanted.split('%').next().unwrap_or_default();
        self.name.to_lowercase().contains(&wanted.to_lowercase())
            || self.ipv4.is_some_and(|a| ip.parse() == Ok(a)) || self.ipv6.is_some_and(|a| ip.parse() == Ok(a))
    }

    /// Every way to it, the best one first
    pub fn addresses(&self) -> Result<Vec<SocketAddr>> {
        let mut out = Vec::new();
        if let Some(ip) = self.ipv6 {
            let scope = if ip.is_unicast_link_local() { index_of(&self.ifname) } else { 0 };
            out.push(SocketAddrV6::new(ip, self.port, 0, scope).into());
        }
        out.extend(self.ipv4.map(|ip| SocketAddr::from((ip, self.port))));
        if out.is_empty() {
            let found = (self.host.as_str(), self.port).to_socket_addrs();
            out.extend(found.map_err(|_| Error::bad(format!("there is no address for {}", self.host)))?);
        }
        Ok(out)
    }
}

fn index_of(ifname: &str) -> u32 {
    // SAFETY: the name ends with a zero
    std::ffi::CString::new(ifname).map_or(0, |name| unsafe { libc::if_nametoindex(name.as_ptr()) })
}

/// The receivers on the AWDL interface and, with `lan`, on the other networks. The first word on one that is
/// on both has the AWDL interface.
pub fn discover(ifname: &str, time: Duration, lan: bool) -> Vec<Target> {
    let others = lan.then(|| thread::spawn(move || on_lan("_airplay._tcp", time.min(Duration::from_secs(3)))));
    let mut found = on_awdl(ifname, time).unwrap_or_else(|e| {
        log::debug!("No AirPlay receivers on {ifname}: {e}");
        Vec::new()
    });
    found.sort_by(|a, b| a.name.cmp(&b.name));
    for target in others.and_then(|t| t.join().ok()).unwrap_or_default() {
        if !found.iter().any(|f| f.key() == target.key()) {
            found.push(target);
        }
    }
    found
}

fn on_awdl(ifname: &str, time: Duration) -> Result<Vec<Target>> {
    let link = Link::new(ifname);
    if link.find().is_none() {
        return Ok(Vec::new());
    }
    let found = look(&link.ready()?, &[AIRPLAY_SERVICE, RAOP_SERVICE], time)?;
    Ok(found.into_iter().filter(|s| s.service_type == AIRPLAY_SERVICE).map(Target::from).collect())
}

/// What avahi knows of the other networks. One receiver that does not answer must not hide the others: what
/// was found by the end of the time counts.
pub fn on_lan(service: &str, time: Duration) -> Vec<Target> {
    let Some(avahi) = program::on_path("avahi-browse") else { return Vec::new() };
    let found = program::ask(Command::new(avahi).args(["-rtpk", service]), time.max(Duration::from_secs(1)));
    found.map(|(out, _)| from_avahi(&String::from_utf8_lossy(&out))).unwrap_or_default()
}

/// One line for each address: =;interface;IPv4 or IPv6;name;type;domain;host;address;port;texts
fn from_avahi(text: &str) -> Vec<Target> {
    let mut out: Vec<Target> = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.splitn(10, ';').collect();
        let &["=", ifname, _, name, _, _, host, address, port, txt] = &parts[..] else { continue };
        let Ok(port) = port.parse() else { continue };
        // "key=value" "key=value"
        let txt = txt.split('"').skip(1).step_by(2).filter(|t| !t.is_empty()).map(|t| {
            let (key, value) = t.split_once('=').unwrap_or((t, ""));
            (key.to_lowercase(), value.to_string())
        }).collect();
        let new = Target { name: unescape(name), host: host.into(), port, ifname: ifname.into(), txt, ..Default::default() };
        let at = out.iter().position(|t| t.key() == new.key()).unwrap_or_else(|| {
            out.push(new);
            out.len() - 1
        });
        let target = &mut out[at];
        if let Ok(ip) = address.parse() {
            target.ipv4.get_or_insert(ip);
        } else if let Ok(ip) = address.parse() && target.ipv6.is_none() {
            (target.ipv6, target.ifname) = (Some(ip), ifname.into()); // a link-local address only works there
        }
    }
    out
}

/// avahi-browse writes what is special to it as \DDD, a byte in decimal, or behind a backslash.
fn unescape(text: &str) -> String {
    let (mut out, mut rest) = (Vec::with_capacity(text.len()), text.as_bytes());
    while let [byte, after @ ..] = rest {
        rest = after;
        if *byte != b'\\' {
            out.push(*byte);
        } else if let Some(code) = after.get(..3).filter(|d| d.iter().all(u8::is_ascii_digit)) {
            out.push(code.iter().fold(0u32, |n, d| n * 10 + u32::from(d - b'0')) as u8);
            rest = &after[3..];
        } else if let [special, after @ ..] = after {
            out.push(*special); // one more backslash, too
            rest = after;
        }
    }
    String::from_utf8_lossy(&out).into()
}

// -------------------------------------------------------------------------------- showing it something

/// The connection to a receiver
pub struct Client {
    web: web::Client,
    session: String,
}

impl Client {
    pub fn new(to: &Target) -> Result<Client> {
        Ok(Client { web: web::Client::new(to.addresses()?, ANSWER_TIME), session: token_hex(16) })
    }

    /// The answer, a refusal too
    fn ask(&mut self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<(u16, Vec<u8>)> {
        let ours = [("User-Agent", "MediaControl/1.0"), ("X-Apple-Session-ID", &self.session)];
        self.web.request(method, path, &[&ours, headers].concat(), body)
    }

    fn request(&mut self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<(u16, Vec<u8>)> {
        let (status, answer) = self.ask(method, path, headers, body)?;
        if status >= 400 {
            return Err(Error::bad(format!("the receiver refused {path}: HTTP {status}")));
        }
        Ok((status, answer))
    }

    /// What it says about itself
    pub fn info(&mut self) -> Result<Plist> {
        let (status, answer) = self.request("GET", "/server-info", &[], b"")?;
        let read = Plist::read(&answer).ok().filter(|p| matches!(p, Plist::Dict(_)));
        Ok(read.unwrap_or_else(|| dict([("status", u64::from(status).into()), ("raw_length", (answer.len() as u64).into())])))
    }

    pub fn show_photo(&mut self, photo: &[u8]) -> Result<u16> {
        Ok(self.request("PUT", "/photo", &[("X-Apple-Transition", "None")], photo)?.0)
    }

    pub fn play(&mut self, url: &str) -> Result<u16> {
        if url.contains(char::is_control) {
            return Err(Error::bad("an address cannot hold control characters"));
        }
        let body = format!("Content-Location: {url}\nStart-Position: 0.000000\n");
        Ok(self.request("POST", "/play", &[("Content-Type", "text/parameters")], body.as_bytes())?.0)
    }

    /// How long the video is and where in it we are, in seconds; zeros if it does not play
    fn playing(&mut self) -> Result<(f64, f64)> {
        // With nothing to play some answer with an error
        let (status, answer) = self.ask("GET", "/playback-info", &[], b"")?;
        let info = Plist::read(&answer).ok().filter(|_| status < 400).unwrap_or(Plist::Null);
        Ok((number(info.get("duration")), number(info.get("position"))))
    }
}

fn number(value: Option<&Plist>) -> f64 {
    match value {
        Some(Plist::Real(n)) => *n,
        Some(Plist::Int(n)) => *n as f64,
        _ => 0.0,
    }
}

/// Show a photo, a video or an address on a receiver. A video of ours is read from us while it plays: we stay
/// for as long as `wait` says, or until it was played.
pub fn cast(to: &Target, media: &str, wait: Option<Duration>) -> Result<u16> {
    let mut client = Client::new(to)?;
    if media.starts_with("http://") || media.starts_with("https://") {
        return client.play(media);
    }
    let path = fs::canonicalize(from_home(media, std::env::var_os("HOME").map(PathBuf::from))).map_err(|e| Error::bad(format!("{media}: {}", Error::from(e))))?;
    if !path.is_file() {
        return Err(Error::bad(format!("{media} is not a file")));
    }
    let ending = path.extension().unwrap_or_default().to_string_lossy().to_lowercase();
    if PHOTOS.contains(&&*ending) {
        let status = client.show_photo(&fs::read(&path)?)?;
        thread::sleep(wait.unwrap_or_default());
        return Ok(status);
    }
    let server = Media::start(&path, client.web.local_addr()?)?;
    log::info!("{} can be had at {}", path.display(), server.url);
    let status = client.play(&server.url)?;
    match wait {
        Some(time) => thread::sleep(time),
        None => until_played(|| client.playing(), || server.idle_for(), thread::sleep),
    }
    Ok(status)
}

/// ~ stands for this home folder
pub fn from_home(path: &str, home: Option<PathBuf>) -> PathBuf {
    match (path.strip_prefix("~/"), home) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => path.into(),
    }
}

/// The receiver reads the file from us while it plays, so we stay until it is done with it.
fn until_played(mut playing: impl FnMut() -> Result<(f64, f64)>, idle_for: impl Fn() -> Duration, pause: impl Fn(Duration)) {
    let mut started = false;
    loop {
        pause(Duration::from_secs(2));
        let said = playing();
        let (duration, position) = *said.as_ref().unwrap_or(&(0.0, 0.0));
        started |= duration > 0.0;
        if started && said.is_ok() && (duration <= 0.0 || position >= duration - 0.5) {
            return;
        }
        if (said.is_err() || !started) && idle_for() > Duration::from_secs(60) {
            return;
        }
    }
}

/// Who reads the file now, and when that last changed
struct Use {
    readers: usize,
    since: Instant,
}

/// Gives one file to the receiver, under an address nobody can guess
struct Media {
    url: String,
    _server: web::Server,
    used: Arc<Mutex<Use>>,
}

impl Media {
    /// On the address the receiver sees us under
    fn start(file: &Path, mut here: SocketAddr) -> Result<Media> {
        here.set_port(0);
        let listener = serve::listen(here, |_| {})?;
        here.set_port(listener.local_addr()?.port());
        let folder = format!("/{}/", token_hex(12));
        let name = file.file_name().unwrap_or_default().to_string_lossy();
        let url = format!("http://{}{folder}{}", host_of(&here), escape(&name));
        let used = Arc::new(Mutex::new(Use { readers: 0, since: Instant::now() }));
        let (file, kind, user) = (file.to_path_buf(), kind_of(&name), used.clone());
        let server = web::Server::start("airplay-media", listener, move |r| {
            if !r.path.starts_with(&folder) || !matches!(&*r.method, "GET" | "HEAD") {
                return Err(Fault::Status(404));
            }
            let count = |by: isize| {
                let mut u = user.hold();
                (u.readers, u.since) = (u.readers.saturating_add_signed(by), Instant::now());
            };
            count(1);
            let result = send(r, &file, kind);
            count(-1);
            result
        })?;
        Ok(Media { url, _server: server, used })
    }

    /// Since the receiver last read from us
    fn idle_for(&self) -> Duration {
        let used = self.used.hold();
        if used.readers > 0 { Duration::ZERO } else { used.since.elapsed() }
    }
}

fn kind_of(name: &str) -> &'static str {
    let ending = name.rsplit_once('.').map(|(_, e)| e.to_lowercase()).unwrap_or_default();
    match &*ending {
        "mp4" | "m4v" => "video/mp4",
        "mov" | "qt" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "webm" => "video/webm",
        "avi" => "video/x-msvideo",
        "mpg" | "mpeg" => "video/mpeg",
        "ts" | "m2ts" => "video/mp2t",
        "m3u8" => "application/vnd.apple.mpegurl",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "aac" => "audio/aac",
        "wav" => "audio/x-wav",
        "flac" => "audio/flac",
        _ => "application/octet-stream",
    }
}

/// The file, or the part of it that was asked for
fn send(r: &mut Request, file: &Path, kind: &str) -> Answered {
    let mut file = File::open(file)?;
    let size = file.metadata()?.len();
    let mut headers = vec![("Content-Type", kind), ("Accept-Ranges", "bytes")];
    let (status, from, length) = match part(r.headers.text("Range"), size) {
        Part::All => (200, 0, size),
        Part::Some(from, length) => (206, from, length),
        Part::Nowhere => return r.answer(416, &[("Content-Range", &format!("bytes */{size}"))], b""),
    };
    let range = format!("bytes {from}-{}/{size}", (from + length).saturating_sub(1));
    if status == 206 {
        headers.push(("Content-Range", &range));
    }
    let mut left = length;
    let length = length.to_string();
    headers.push(("Content-Length", &length));
    r.begin(status, &headers)?;
    if r.method == "HEAD" {
        return Ok(());
    }
    file.seek(SeekFrom::Start(from))?;
    let mut buf = vec![0; 256 << 10];
    while left > 0 {
        let most = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
        let n = file.read(&mut buf[..most])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the file got shorter").into());
        }
        r.write(&[&buf[..n]])?;
        left -= n as u64;
    }
    Ok(())
}

#[derive(Debug, PartialEq)]
enum Part {
    All,
    /// From here, so many bytes
    Some(u64, u64),
    /// It is not in the file
    Nowhere,
}

/// What of a file of this size a "Range: bytes=" asks for: the first of several, all if it makes no sense
fn part(range: &str, size: u64) -> Part {
    let spec = range.strip_prefix("bytes=").and_then(|r| r.split(',').next()?.trim().split_once('-'));
    let bounds = match spec {
        Some(("", last)) => last.parse().map(|n: u64| (size.saturating_sub(n), size)),
        Some((from, "")) => from.parse().map(|n| (n, size)),
        Some((from, to)) => from.parse().and_then(|n| Ok((n, to.parse::<u64>()?.saturating_add(1).min(size)))),
        None => return Part::All,
    };
    match bounds {
        Ok((from, end)) if from < end => Part::Some(from, end - from),
        Ok(_) => Part::Nowhere,
        Err(_) => Part::All,
    }
}

// ---------------------------------------------------------------------------------------- being one

/// What we claim to be, in every place
const MODEL: &str = "AuroraLinux1,1";
const VERSION: &str = "220.68";
const FEATURES: u64 = 0x5A7F_FFF7;

/// A receiver for photos and links on the AWDL interface, until it is dropped
pub struct Receiver {
    _beacon: Option<Advertiser>,
    _mdns: Mdns,
    _server: web::Server,
}

pub struct Options<'a> {
    pub ifname: &'a str,
    /// What others see it as
    pub name: &'a str,
    pub port: u16,
    pub folder: &'a Path,
    /// Whose photos they are, if we run as root for somebody
    pub owner: Option<User>,
    /// The Bluetooth adapter to tell devices nearby with
    pub adapter: Option<u16>,
}

impl Receiver {
    pub fn start(o: &Options) -> Result<Receiver> {
        let on = Link::new(o.ifname).ready()?;
        let photos = Photos { folder: o.folder.into(), owner: o.owner.clone() };
        photos.there(prepare)?.map_err(|e| {
            let whose = o.owner.is_some() && e.kind() == io::ErrorKind::PermissionDenied;
            let hint = if whose { " (photos are saved with your own rights, not with those of root)" } else { "" };
            Error::bad(format!("{}: {}{hint}", o.folder.display(), Error::from(e)))
        })?;
        let id = mac_text(on.mac).to_uppercase();
        let addr = SocketAddrV6::new(on.ipv6, o.port, 0, on.index);
        let listener = serve::listen(addr.into(), |_| {}).map_err(|e| Error::bad(format!("port {} is not free: {}", o.port, Error::from(e))))?;
        let server = receive(listener, photos, id.clone())?;
        let neighbors = Arc::new(Neighbors::start(&on));
        let mdns = Mdns::start(mdns::Core::new(&on.name, &[], Duration::from_secs(5)), on.index, neighbors)?;
        let txt = [("deviceid", &*id), ("features", "0x5A7FFFF7,0x1E"), ("flags", "0x4"), ("model", MODEL), ("srcvers", VERSION), ("vv", "2")];
        mdns.publish(dns::Service {
            service_type: AIRPLAY_SERVICE.into(), instance: dns::escape_label(&dns::instance_label(o.name)),
            host: format!("{}.local.", names::dns_label(o.name)), ipv6: on.ipv6, ipv4: None, port: server.port(),
            txt: txt.map(|(k, v)| (k.into(), v.into())).into(), quic: None,
        })?;
        mdns.burst(3, Duration::from_millis(200));
        let beacon = o.adapter.and_then(|adapter| {
            let ours = AirPlayTarget { flags: 0, seed: 1, ipv4: Ipv4Addr::UNSPECIFIED }.advertisement();
            // The service may be using the first place for its own
            Advertiser::start(adapter, 2, &ours).map_err(|e| log::warn!("Devices nearby are not told over Bluetooth: {e}")).ok()
        });
        log::info!("AirPlay receiver on [{}%{}]:{} as {}. Photos go to {}", on.ipv6, on.name, server.port(), o.name, o.folder.display());
        Ok(Receiver { _beacon: beacon, _mdns: mdns, _server: server })
    }
}

#[derive(Default)]
struct Playing {
    on: bool,
    rate: f64,
    position: f64,
}

/// Where the photos go
struct Photos {
    folder: PathBuf,
    owner: Option<User>,
}

impl Photos {
    /// Do this in the folder, with the rights of its owner
    fn there<T: Send>(&self, job: impl FnOnce(&Path) -> T + Send) -> Result<T> {
        match &self.owner {
            #[cfg(target_os = "linux")]
            Some(owner) => owner.on_disk(|| job(&self.folder)),
            _ => Ok(job(&self.folder)),
        }
    }
}

/// Is there a folder that takes files? Better now than with the first photo.
fn prepare(folder: &Path) -> io::Result<()> {
    fs::create_dir_all(folder)?;
    let trial = folder.join(format!(".airplay-{}.part", token_hex(4)));
    File::options().write(true).create_new(true).open(&trial)?;
    fs::remove_file(trial)
}

fn receive(listener: TcpListener, photos: Photos, id: String) -> Result<web::Server> {
    let playing = Mutex::new(Playing::default());
    web::Server::start("airplay", listener, move |r| {
        let path = r.path.clone();
        let path = |start| path.starts_with(start);
        match &*r.method {
            "GET" if path("/server-info") => tell(r, dict([
                ("deviceid", id.as_str().into()), ("features", FEATURES.into()), ("model", MODEL.into()), ("protovers", "1.0".into()),
                ("srcvers", VERSION.into()),
            ])),
            "GET" if path("/playback-info") => {
                let info = {
                    let p = playing.hold();
                    dict([("duration", Plist::Real(0.0)), ("position", Plist::Real(p.position)), ("rate", Plist::Real(p.rate)), ("readyToPlay", p.on.into())])
                };
                tell(r, info)
            }
            "PUT" if path("/photo") => {
                let size = r.expect(MAX_PHOTO)?;
                let (photo, size) = photos.there(|folder| {
                    let room = disk_space(folder)?.0.checked_sub(DISK_RESERVE).filter(|room| size <= *room).ok_or(Fault::Status(507))?;
                    save(r, folder, room)
                })??;
                log::info!("AirPlay: a photo ({size} bytes): {}", photo.display());
                r.answer(200, &[], b"")
            }
            "POST" => {
                let body = r.body(MAX_COMMAND)?;
                let mut p = playing.hold();
                if path("/play") {
                    let (url, position) = what_to_play(&body);
                    log::info!("AirPlay: a link, from {position:.2} s: {}", names::shown(&url, "none", 2000));
                    *p = Playing { on: !url.is_empty(), rate: 1.0, position };
                } else if path("/stop") {
                    (p.on, p.rate) = (false, 0.0);
                } else if path("/rate") {
                    p.rate = query_value(&r.query, "value").map_or(Some(1.0), |v| v.parse().ok()).filter(|v: &f64| v.is_finite()).unwrap_or(p.rate);
                }
                drop(p);
                r.answer(200, &[], b"")
            }
            _ => Err(Fault::Status(404)),
        }
    })
}

fn tell(r: &mut Request, info: Plist) -> Answered {
    let body = info.to_xml()?;
    r.answer(200, &[("Content-Type", "text/x-apple-plist+xml")], &body)
}

/// The address and the second to begin at, from a property list or from lines of "name: value"
fn what_to_play(body: &[u8]) -> (String, f64) {
    if body.starts_with(b"bplist") || body.trim_ascii_start().starts_with(b"<?xml") {
        let info = Plist::read(body).unwrap_or(Plist::Null);
        return (info.get("Content-Location").and_then(Plist::text).unwrap_or_default().into(), number(info.get("Start-Position")));
    }
    let text = String::from_utf8_lossy(body);
    let lines: HashMap<String, &str> = text.lines().filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_lowercase(), v.trim())).collect();
    let value = |name| lines.get(name).copied().unwrap_or_default();
    (value("content-location").into(), value("start-position").parse().ok().filter(|p: &f64| p.is_finite()).unwrap_or(0.0))
}

/// The photo goes to the disk as it comes, if there is room: not everybody says before how big it is. It gets its
/// name once it is whole; one that is not leaves nothing.
fn save(r: &mut Request, folder: &Path, room: u64) -> Answered<(PathBuf, u64)> {
    let name = format!("airplay-{}-{}", clock(), token_hex(4));
    let part = folder.join(format!(".{name}.part"));
    let mut file = File::options().write(true).create_new(true).open(&part)?;
    let (mut start, mut size, mut full) = (Vec::new(), 0, false);
    let result = r.each(|piece| {
        start.extend_from_slice(&piece[..piece.len().min(4 - start.len().min(4))]);
        size += piece.len() as u64;
        full = size > room;
        if full { Err(io::ErrorKind::StorageFull.into()) } else { file.write_all(piece) }
    }).map_err(|e| if full { Fault::Status(507) } else { e }).and_then(|()| {
        let photo = folder.join(name + if start == b"\x89PNG" { ".png" } else { ".jpg" });
        fs::rename(&part, &photo)?;
        Ok((photo, size))
    });
    if result.is_err() {
        let _ = fs::remove_file(&part);
    }
    result
}

/// The time here, as a part of a file name
fn clock() -> String {
    // SAFETY: both pointers lead to what the functions fill in
    let t = unsafe {
        let (now, mut t) = (libc::time(std::ptr::null_mut()), std::mem::zeroed::<libc::tm>());
        libc::localtime_r(&now, &mut t);
        t
    };
    format!("{:04}{:02}{:02}-{:02}{:02}{:02}", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TempDir;
    use std::cell::RefCell;
    use std::net::{Shutdown, TcpStream};

    fn here(server: &web::Server) -> Target {
        Target { ipv6: Some(Ipv6Addr::LOCALHOST), port: server.port(), ..Default::default() }
    }

    fn receiver(folder: &Path) -> (web::Server, Target) {
        let listener = serve::listen("[::1]:0".parse().unwrap(), |_| {}).unwrap();
        let server = receive(listener, Photos { folder: folder.into(), owner: None }, "02:00:00:00:00:01".into()).unwrap();
        let target = here(&server);
        (server, target)
    }

    #[test]
    fn photos() {
        let dir = TempDir::new();
        let (server, target) = receiver(dir.path());
        let mut client = Client::new(&target).unwrap();
        let png = [&b"\x89PNG"[..], &[7; 700_000]].concat();
        assert_eq!(client.show_photo(&png).unwrap(), 200);
        assert_eq!(client.show_photo(b"").unwrap(), 200);
        let mut files: Vec<PathBuf> = fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().path()).collect();
        files.sort_by_key(|f| f.metadata().unwrap().len());
        assert_eq!(files.iter().map(|f| f.extension().unwrap().to_str().unwrap()).collect::<Vec<_>>(), ["jpg", "png"]);
        assert_eq!(fs::read(&files[1]).unwrap(), png);
        // Half of one is not kept, and gets no answer
        let mut sock = TcpStream::connect(("::1", server.port())).unwrap();
        sock.write_all(&[&b"PUT /photo HTTP/1.1\r\nContent-Length: 5000\r\n\r\n"[..], &[0; 1000]].concat()).unwrap();
        sock.shutdown(Shutdown::Write).unwrap();
        assert_eq!(sock.read(&mut [0; 100]).unwrap(), 0);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        for (first, size, status) in [("PUT /photo", "999999999999999", 413), ("POST /play", "999999999", 413), ("PUT /photo", "-1", 400), ("POST /play", "x", 400)] {
            let mut sock = TcpStream::connect(("::1", server.port())).unwrap();
            sock.write_all(format!("{first} HTTP/1.1\r\nContent-Length: {size}\r\n\r\n").as_bytes()).unwrap();
            let mut answer = [0; 12];
            sock.read_exact(&mut answer).unwrap();
            assert_eq!(answer, *format!("HTTP/1.1 {status}").as_bytes(), "{first} {size}");
        }
    }

    #[test]
    fn links() {
        let dir = TempDir::new();
        let (_server, target) = receiver(dir.path());
        let mut client = Client::new(&target).unwrap();
        let info = client.info().unwrap();
        assert_eq!((info.get("model").unwrap(), info.get("features").unwrap()), (&MODEL.into(), &FEATURES.into()));
        let state = |c: &mut Client| {
            let p = Plist::read(&c.request("GET", "/playback-info", &[], b"").unwrap().1).unwrap();
            (p.get("readyToPlay") == Some(&true.into()), number(p.get("rate")), number(p.get("position")))
        };
        assert_eq!(state(&mut client), (false, 0.0, 0.0));
        client.play("https://example.org/?a=1:2").unwrap();
        assert_eq!(state(&mut client), (true, 1.0, 0.0));
        client.request("POST", "/rate?value=0.500000", &[], b"").unwrap();
        client.request("POST", "/rate?value=x", &[], b"").unwrap();
        assert_eq!(state(&mut client).1, 0.5);
        client.request("POST", "/stop", &[], b"").unwrap();
        assert_eq!(state(&mut client), (false, 0.0, 0.0));
        assert!(client.play("http://a\nb").is_err());
        assert!(client.request("GET", "/other", &[], b"").unwrap_err().to_string().contains("404"));
        let list = dict([("Content-Location", "http://x".into()), ("Start-Position", 3u64.into())]);
        for (body, want) in [
            (list.to_binary(), ("http://x", 3.0)), (list.to_xml().unwrap(), ("http://x", 3.0)), (b"bplist00".to_vec(), ("", 0.0)),
            (b"content-location: http://x:80/y\r\nSTART-POSITION: 1.5\n".to_vec(), ("http://x:80/y", 1.5)), (b"\xff".to_vec(), ("", 0.0)),
            (b"Start-Position: nan".to_vec(), ("", 0.0)),
        ] {
            assert_eq!(what_to_play(&body), (want.0.to_string(), want.1));
        }
    }

    #[test]
    fn it_plays_nothing_any_more() {
        let listener = serve::listen("[::1]:0".parse().unwrap(), |_| {}).unwrap();
        let server = web::Server::start("test", listener, |_| Err(Fault::Status(500))).unwrap();
        let mut client = Client::new(&here(&server)).unwrap();
        assert_eq!(client.playing().unwrap(), (0.0, 0.0));
        assert!(client.play("http://x").is_err());
    }

    #[test]
    fn no_room_for_a_photo() {
        let dir = TempDir::new();
        let (listener, folder) = (serve::listen("[::1]:0".parse().unwrap(), |_| {}).unwrap(), dir.path().to_path_buf());
        let server = web::Server::start("test", listener, move |r| {
            r.expect(MAX_PHOTO)?;
            save(r, &folder, 1000)?;
            r.answer(200, &[], b"")
        }).unwrap();
        let mut sock = TcpStream::connect(("::1", server.port())).unwrap();
        for (size, status) in [(1000, "200"), (1001, "507")] {
            sock.write_all(&[format!("PUT /photo HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{size:x}\r\n").as_bytes(), &vec![0; size], b"\r\n0\r\n\r\n"].concat()).unwrap();
            let mut buf = [0; 1000];
            let n = sock.read(&mut buf).unwrap();
            assert_eq!(&buf[9..12], status.as_bytes(), "{}", String::from_utf8_lossy(&buf[..n]));
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn parts_of_a_file() {
        let dir = TempDir::new();
        let file = dir.path().join("a clip.mp4");
        fs::write(&file, b"0123456789").unwrap();
        let media = Media::start(&file, "127.0.0.1:9".parse().unwrap()).unwrap();
        let (_, rest) = media.url.split_once("http://").unwrap();
        let (addr, path) = rest.split_once('/').unwrap();
        assert!(path.ends_with("/a%20clip.mp4"));
        let path = format!("/{path}");
        let mut c = web::Client::new(vec![addr.parse().unwrap()], ANSWER_TIME);
        for (range, status, body) in [
            ("bytes=2-4", 206, "234"), ("bytes=-3", 206, "789"), ("bytes=7-", 206, "789"), ("bytes=8-99", 206, "89"), ("bytes=10-", 416, ""),
            ("bytes=5-2", 416, ""), ("bytes=a-b", 200, "0123456789"), ("", 200, "0123456789"), ("bytes=-", 200, "0123456789"), ("bytes=1-1,3-4", 206, "1"),
        ] {
            assert_eq!(c.request("GET", &path, &[("Range", range)], b"").unwrap(), (status, body.into()), "{range}");
        }
        assert_eq!(c.request("GET", "/a%20clip.mp4", &[], b"").unwrap().0, 404);
        assert_eq!(part("bytes=0-0", 0), Part::Nowhere);
        fs::write(&file, b"").unwrap();
        assert_eq!(c.request("GET", &path, &[], b"").unwrap(), (200, vec![]));
        assert!(media.idle_for() < Duration::from_secs(5));
    }

    #[test]
    fn a_video_is_served_until_it_was_played() {
        let run = |said: Vec<Option<(f64, f64)>>, idle: u64| {
            let (count, said) = (RefCell::new(0), RefCell::new(said.into_iter()));
            until_played(|| said.borrow_mut().next().expect("it should have ended").ok_or(Error::Cancelled), || Duration::from_secs(idle), |_| *count.borrow_mut() += 1);
            count.into_inner()
        };
        assert_eq!(run(vec![Some((0.0, 0.0)), Some((9.0, 1.0)), Some((9.0, 8.9))], 0), 3);
        assert_eq!(run(vec![Some((9.0, 1.0)), None, Some((0.0, 0.0))], 0), 3, "it plays something else now");
        assert_eq!(run(vec![Some((9.0, 1.0)), None], 61), 2, "gone");
        assert_eq!(run(vec![Some((0.0, 0.0))], 61), 1, "never began");
    }

    #[test]
    fn what_avahi_found() {
        let text = "+;wlan0;IPv4;x;_airplay._tcp;local\n\
                    =;wlan0;IPv4;Caf\\195\\169\\032TV\\.\\\\1;_airplay._tcp;local;tv.local;192.0.2.7;7000;\"deviceid=AA\" \"model=TV\" \"a;b=c\"\n\
                    =;eth0;IPv6;x;_airplay._tcp;local;tv.local;fe80::7;7000;\"deviceid=AA\"\n\
                    =;eth0;IPv6;x;_airplay._tcp;local;tv.local;fe80::7;port;\"deviceid=AB\"\n";
        let found = from_avahi(text);
        assert_eq!(found.len(), 1);
        let t = &found[0];
        assert_eq!((&*t.name, t.ipv4, t.model(), t.id(), &*t.to_string()), ("Café TV.\\1", "192.0.2.7".parse().ok(), "TV", "AA", "[fe80::7%eth0]:7000"));
        assert!(t.answers_to("café") && t.answers_to("192.0.2.7") && t.answers_to("fe80::7%eth0") && !t.answers_to("192.0.2.70"));
    }

    #[test]
    fn typed_addresses() {
        for (text, want) in [
            ("tv.local", "tv.local:7000"), ("192.0.2.7:80", "192.0.2.7:80"), ("fe80::7", "[fe80::7%awdl0]:7000"), ("fe80::7%lo", "[fe80::7%lo]:7000"),
            ("[fe80::7%lo]:81", "[fe80::7%lo]:81"), ("[2001:db8::1]", "[2001:db8::1]:7000"),
        ] {
            assert_eq!(Target::parse(text, "awdl0").unwrap().to_string(), want);
        }
        for text in ["", ":80", "tv:x", "[fe80::7", "[fe80::7]80", "fe80::x::1", "[tv]:70000"] {
            assert!(Target::parse(text, "awdl0").is_err(), "{text}");
        }
    }
}
