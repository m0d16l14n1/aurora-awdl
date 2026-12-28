// SPDX-License-Identifier: GPL-2.0-only
//! What is copied on the user's Mac or iPhone, on the clipboard here, with nothing installed there.
//!
//! Apple devices of one account offer their clipboard to each other. This is the asking side of that: it
//! finds the devices on the local network and over AWDL, keeps one connection to each, and puts what was
//! copied on the clipboard here. How they are spoken to: `companion`.
//!
//! It needs the identity of a device of that account, which the user brings from a Mac of theirs (`import`).
//! Without it nothing here runs. Pictures, files and long texts come over a second connection, which also
//! needs the certificate of that account.
//!
//! The other direction is not possible this way: an Apple device asks only devices that its account knows.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use indexmap::IndexMap;
use rustls::ClientConfig;

use super::copy::{Content, Data, HTML, RTF, Shelf};
use super::data::{URI_LIST, files_content, image_content, mark_secret, paths_of, text_content};
use super::pair::der;
use super::wayland::SILENCE;
use super::{Board, Latest, Told, now, private_dir, replace_private};
use crate::cert::{Cert, write_private};
use crate::companion::bulk::{Fetch, Note};
use crate::companion::find::{Endpoint, Look};
use crate::companion::identity::{IDENTITY_FILE, IDS_FILE, Identity};
use crate::companion::pasteboard::{Kind, Pasteboard};
use crate::companion::session::{Fault, Session};
use crate::names::{shown, shown_name};
use crate::sock::Stop;
use crate::tls::client_config_showing;
use crate::util::{Lock, computer_name, unix_time};
use crate::{Error, Result};

const KEY_FILES: [&str; 2] = ["certificate.pem", "key.pem"];
/// All that may be in the folder, also what an earlier version took over
const FILES: [&str; 6] = [IDENTITY_FILE, IDS_FILE, KEY_FILES[0], KEY_FILES[1], "validation_record.cms", ALLOWED];
/// The devices that the user knows although they could not prove who they are: ID and name
const ALLOWED: &str = "allowed.json";
const MAX_FILE: u64 = 1 << 20;

/// A copy is fetched as soon as it is made, so that pasting is at once. Not when it is this large.
const MAX_FETCH: u64 = 200_000_000;
const MAX_ECHO: usize = 1 << 20;

// Seconds
/// A device is in use for this long after the last copy or hint
const ACTIVE_FOR: f64 = 600.0;
const HINT_FOR: f64 = 60.0;
/// Which of two copies is the newer one cannot be told if we did not hear from the device for this long
const BLIND: f64 = 30.0;
/// It does not know the identity: it is somebody else's
const REFUSED_FOR: f64 = 900.0;
/// The longest that one of the user's is left alone that did not answer, and any other one: it may be theirs, too
const SILENT_FOR: (f64, f64) = (60.0, 120.0);

/// A connection that was quiet for this long may be dead, which looks the same as a device that says nothing
const QUIET: Duration = Duration::from_secs(30);
const FETCH_TRIES: u32 = 3;
/// How often a device of the user's may fail before it counts as gone, and any other one
const FAILS: (u32, u32) = (4, 2);
/// Everybody nearby can say that they are a device. So many are asked at a time, beside those that are the user's.
const MAX_STRANGERS: usize = 16;
const MAX_WAYS: usize = 8;
/// Names that a device is known by. Over AWDL it takes another one from time to time.
const MAX_KEYS: usize = 16;
const MAX_QUESTIONS: usize = 3;

const SECRET: [&str; 2] = ["org.nspasteboard.ConcealedType", "org.nspasteboard.TransientType"];
const TEXTS: [&str; 4] = ["public.utf8-plain-text", "public.text", "public.utf16-plain-text", "public.utf16-external-plain-text"];
const PICTURES: [(&str, &str); 5] = [("public.png", "image/png"), ("public.jpeg", "image/jpeg"), ("public.tiff", "image/tiff"),
                                     ("public.heic", "image/heic"), ("com.compuserve.gif", "image/gif")];

/// How long things take; less in tests
#[derive(Clone, Copy)]
struct Pace {
    /// Between two questions while the device is in use, and else
    active: Duration,
    idle: Duration,
    /// Between two searches when no device is here, and else
    none: Duration,
    some: Duration,
    /// After the first failure; then twice as long each time
    again: Duration,
    /// Until something is fetched once more
    fetch: Duration,
}

const PACE: Pace = Pace {
    active: Duration::from_secs(2), idle: Duration::from_secs(15), none: Duration::from_secs(15), some: Duration::from_secs(90),
    again: Duration::from_secs(1), fetch: Duration::from_secs(30),
};

// ----------------------------------------------------------------------------------------------- the identity

/// Take over the files that a user brought from their Mac, in place of all that were there. The answer is what
/// works with them. After an error everything is as it was.
pub fn import(source: &Path, folder: &Path) -> Result<&'static str> {
    let mut below: Vec<PathBuf> = fs::read_dir(source).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    below.sort();
    below.insert(0, source.into());
    let mut found: Vec<(&str, Vec<u8>)> = Vec::new();
    for name in [IDENTITY_FILE, IDS_FILE, KEY_FILES[0], KEY_FILES[1]] {
        if let Some(path) = below.iter().map(|folder| folder.join(name)).find(|p| p.is_file()) {
            let mut raw = Vec::new();
            fs::File::open(path)?.take(MAX_FILE + 1).read_to_end(&mut raw)?;
            if raw.len() as u64 > MAX_FILE {
                return Err(Error::bad(format!("{name} is too large to be what it should be")));
            }
            found.push((name, raw));
        }
    }
    let missing: Vec<&str> = [IDENTITY_FILE, IDS_FILE].into_iter().filter(|name| !found.iter().any(|(n, _)| n == name)).collect();
    if !missing.is_empty() {
        return Err(Error::bad(format!("{} not found in {}", missing.join(", "), source.display())));
    }
    private_dir(folder)?;
    let trial = folder.join(".new");
    let _ = fs::remove_dir_all(&trial);
    private_dir(&trial)?;
    let take_over = || {
        found.iter().try_for_each(|(name, raw)| write_private(&trial.join(name), raw))?;
        let new = Identity::load(&trial).map_err(|e| {
            log::info!("The identity files: {e}");
            Error::bad("the identity in these files cannot be read")
        })?;
        // The devices that the user has said are theirs stay with the same identity, and with no other
        let same = Identity::load(folder).is_ok_and(|old| old.public == new.public);
        found.iter().try_for_each(|(name, _)| fs::rename(trial.join(name), folder.join(name)))?;
        for name in FILES.iter().filter(|name| !found.iter().any(|(n, _)| n == *name) && !(same && **name == ALLOWED)) {
            let _ = fs::remove_file(folder.join(name));
        }
        Ok(())
    };
    let done: Result<()> = take_over();
    let _ = fs::remove_dir_all(&trial);
    done.map(|()| if certificate(folder).is_ok() { "text, pictures and files" } else { "text" })
}

pub fn forget(folder: &Path) {
    for name in FILES {
        let _ = fs::remove_file(folder.join(name));
    }
}

/// Whether there is an identity. It may still be unusable: `describe` says so.
pub fn is_set_up(folder: &Path) -> bool {
    folder.join(IDENTITY_FILE).is_file()
}

/// What works with the files that are there, or why nothing does
pub fn describe(folder: &Path) -> &'static str {
    match Setup::read(folder) {
        Err(why) => why,
        Ok(Setup { warning: "", .. }) => "text, pictures and files",
        Ok(setup) => setup.warning,
    }
}

/// What there is to work with
struct Setup {
    me: Identity,
    /// Shows the certificate, without which there are no pictures and files
    tls: Option<Arc<ClientConfig>>,
    warning: &'static str,
}

impl Setup {
    fn read(folder: &Path) -> Result<Setup, &'static str> {
        if !is_set_up(folder) {
            return Err("not set up");
        }
        let me = Identity::load(folder).map_err(|e| {
            log::info!("The identity files: {e}");
            "the identity files cannot be read; import them again"
        })?;
        Ok(match certificate(folder) {
            Ok(tls) => Setup { me, tls: Some(tls), warning: "" },
            Err(warning) => Setup { me, tls: None, warning },
        })
    }
}

fn certificate(folder: &Path) -> Result<Arc<ClientConfig>, &'static str> {
    let read = |name| fs::read(folder.join(name)).map_err(|_| "Only text: the certificate for pictures and files is missing");
    let bad = |e: &dyn std::fmt::Display| {
        log::info!("The certificate for pictures and files: {e}");
        "Only text: the certificate for pictures and files cannot be read"
    };
    let cert = Cert::parse(&read(KEY_FILES[0])?, &read(KEY_FILES[1])?).map_err(|e| bad(&e))?;
    if cert.chain.first().and_then(|c| expires(c)).is_some_and(|end| (end as f64) < unix_time()) {
        return Err("Only text: the certificate for pictures and files has expired");
    }
    client_config_showing(&cert).map_err(|e| bad(&e))
}

/// The last second of a certificate, counted from 1970
fn expires(cert: &[u8]) -> Option<i64> {
    let (_, all, ..) = der(cert)?;
    let (_, mut at, ..) = der(all)?;
    if let Some((0xa0, _, _, after)) = der(at) {
        at = after; // the version, which the first one does not have
    }
    for _ in 0..3 {
        at = der(at)?.3; // its number, how it is signed, by whom
    }
    let (_, times, ..) = der(at)?;
    let (kind, end, ..) = der(der(times)?.3)?;
    let digits = std::str::from_utf8(end).ok()?.strip_suffix('Z')?;
    let (year, rest) = digits.split_at_checked(if kind == 0x17 { 2 } else { 4 })?; // UTCTime, or GeneralizedTime
    let year: i64 = year.parse().ok()?;
    let year = match kind {
        0x17 if year < 50 => 2000 + year,
        0x17 => 1900 + year,
        _ => year,
    };
    let part = |i: usize| rest.get(2 * i..2 * i + 2)?.parse::<i64>().ok();
    let (month, day, seconds) = (part(0)?, part(1)?, part(2)? * 3600 + part(3)? * 60 + part(4)?);
    // Years that begin in March: the day that is not always there comes last
    let (y, m) = if month > 2 { (year, month - 3) } else { (year - 1, month + 9) };
    let days = y * 365 + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + (153 * m + 2) / 5 + day - 1 - 719_468;
    Some(days * 86_400 + seconds)
}

fn allowed(folder: &Path) -> HashMap<String, String> {
    fs::read(folder.join(ALLOWED)).ok().and_then(|raw| serde_json::from_slice(&raw).ok()).unwrap_or_default()
}

/// This device is one of the user's, whether it can prove that or not: they have said so.
pub fn allow(folder: &Path, id: &str, name: &str) -> Result<()> {
    let mut all = allowed(folder);
    all.insert(id.into(), name.into());
    replace_private(&folder.join(ALLOWED), serde_json::json!(all).to_string().as_bytes())
}

// -------------------------------------------------------------------------------------------------- one copy

/// One thing that was copied, as something to paste here
struct Copied {
    content: Content,
    /// "text", "picture", the name of a file, "2 files"
    what: String,
    text: Option<String>,
    files: Vec<PathBuf>,
    /// Where they are
    folder: Folder,
}

/// The folder of files that were fetched. It goes unless they get to the clipboard.
#[derive(Default)]
struct Folder(Option<PathBuf>);

impl Drop for Folder {
    fn drop(&mut self) {
        if let Some(folder) = &self.0 {
            let _ = fs::remove_dir_all(folder);
        }
    }
}

/// The same names with the same in them. `ours`: we have put the first ones there. If they are still on the device
/// that they came from, they are not fetched for this.
fn same_files(here: &[PathBuf], new: &[PathBuf], ours: bool) -> bool {
    fn same(here: &Path, new: &Path, ours: bool) -> std::io::Result<bool> {
        let (a, b) = (fs::metadata(here)?, fs::metadata(new)?);
        if here.file_name() != new.file_name() || !a.is_file() || a.len() != b.len() {
            return Ok(false);
        }
        if ours && is_mounted(here) {
            return Ok(true);
        }
        let (mut a, mut b, mut left) = (fs::File::open(here)?, fs::File::open(new)?, a.len());
        let (mut x, mut y) = (vec![0; 64 << 10], vec![0; 64 << 10]);
        while left > 0 {
            let n = left.min(x.len() as u64) as usize;
            a.read_exact(&mut x[..n])?;
            b.read_exact(&mut y[..n])?;
            if x[..n] != y[..n] {
                return Ok(false);
            }
            left -= n as u64;
        }
        Ok(true)
    }
    let sorted = |files: &[PathBuf]| {
        let mut files = files.to_vec();
        files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        files
    };
    here.len() == new.len() && sorted(here).iter().zip(sorted(new)).all(|(a, b)| same(a, &b, ours).unwrap_or(false))
}

/// It is on a file system that a program makes, as `mount` does
fn is_mounted(path: &Path) -> bool {
    const FUSE: i64 = 0x6573_5546;
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else { return false };
    // SAFETY: the path ends with a zero, and the other pointer leads to a statfs, which may be all zeros
    unsafe {
        let mut about: libc::statfs = std::mem::zeroed();
        libc::statfs(path.as_ptr(), &mut about) == 0 && about.f_type as i64 == FUSE
    }
}

/// None if there is nothing for us. The files have been fetched already.
fn read_copy(board: &Pasteboard, files: &[PathBuf]) -> Option<Copied> {
    let mut out = match files {
        [] => read_contents(board),
        [one] => {
            let name = shown(&one.file_name().unwrap_or_default().to_string_lossy(), "file", 63);
            Copied { content: files_content(files, true, false), what: name, text: None, files: files.into(), folder: Folder::default() }
        }
        all => Copied { content: files_content(all, true, false), what: format!("{} files", all.len()), text: None, files: all.into(), folder: Folder::default() },
    };
    if out.content.is_empty() {
        return None;
    }
    if board.items.iter().flatten().any(|kind| SECRET.contains(&kind.uti.as_str())) {
        mark_secret(&mut out.content);
    }
    Some(out)
}

fn read_contents(board: &Pasteboard) -> Copied {
    let part = |item: &[Kind], uti| board.part(item, uti).filter(|raw| !raw.is_empty()).map(<[u8]>::to_vec);
    let texts: Vec<String> = board.items.iter()
        .filter_map(|item| TEXTS.iter().find_map(|uti| Some(decode(uti, board.part(item, uti)?)))).collect();
    let text = Some(texts.join("\n")).filter(|text| !text.is_empty());
    let picture = board.items.iter().find_map(|item| PICTURES.iter().find_map(|(uti, mime)| Some((*mime, part(item, uti)?))));
    let what = if picture.is_some() && text.is_none() { "picture" } else { "text" };
    let mut content = Content::new();
    if let Some((mime, raw)) = picture {
        content.extend(image_content(mime, raw.into()));
    }
    if let Some(text) = &text {
        content.extend(text_content(text));
    }
    // Several things belong together only as text
    if let [item] = &board.items[..] {
        if let Some(html) = part(item, "public.html") {
            content.insert(HTML.into(), html.into());
        }
        if let Some(rtf) = part(item, "public.rtf") {
            content.extend([RTF, "application/rtf"].map(|mime| (mime.to_string(), rtf.clone().into())));
        }
    }
    Copied { content, what: what.into(), text, files: Vec::new(), folder: Folder::default() }
}

fn decode(uti: &str, raw: &[u8]) -> String {
    if !uti.contains("utf16") {
        return String::from_utf8_lossy(raw).into();
    }
    let (raw, big) = match raw {
        [0xfe, 0xff, rest @ ..] => (rest, true),
        [0xff, 0xfe, rest @ ..] => (rest, false),
        _ => (raw, false),
    };
    let units = raw.chunks_exact(2).map(|two| if big { u16::from_be_bytes([two[0], two[1]]) } else { u16::from_le_bytes([two[0], two[1]]) });
    char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)).collect()
}

// ----------------------------------------------------------------------------------------------- the devices

/// Something that a thread waits for, again and again
#[derive(Default)]
struct Bell {
    rung: Mutex<bool>,
    changed: Condvar,
}

impl Bell {
    fn ring(&self) {
        *self.rung.hold() = true;
        self.changed.notify_all();
    }

    fn wait(&self, time: Duration) {
        *self.changed.wait_timeout_while(self.rung.hold(), time, |rung| !*rung).unwrap_or_else(PoisonError::into_inner).0 = false;
    }
}

/// What a device had on its clipboard when we last asked: `Pasteboard::generation`
type Had = Option<[u8; 32]>;

/// What we know of a device. An iPhone goes away each time it locks, so this is kept for when it is back.
#[derive(Clone)]
struct Past {
    /// None: we have never seen its clipboard
    had: Option<Had>,
    /// When it last answered
    heard: f64,
    /// When something was last copied there, or a hint came
    used: f64,
    /// The names it was found under, the last one last: `Endpoint::key`
    keys: Vec<String>,
}

impl Default for Past {
    fn default() -> Past {
        Past { had: None, heard: f64::NEG_INFINITY, used: f64::NEG_INFINITY, keys: Vec::new() }
    }
}

impl Past {
    fn found_under(&mut self, key: String) {
        self.keys.retain(|k| *k != key);
        self.keys.push(key);
        if self.keys.len() > MAX_KEYS {
            self.keys.remove(0);
        }
    }

    /// The other one is the same device: this goes on where that was.
    fn go_on(&mut self, other: Past) {
        let keys = std::mem::replace(self, other).keys;
        keys.into_iter().for_each(|key| self.found_under(key));
    }
}

struct About {
    /// Never empty. The next session goes over the first one.
    ways: Vec<Endpoint>,
    name: String,
    /// What it says is its ID: two of them may have one name. Empty until it has answered.
    id: String,
    /// It is one of the user's: what is copied there may come here
    ours: bool,
    /// One of the user's was found under this name before. Another one can take the name.
    known: bool,
    past: Past,
}

impl About {
    /// Take the ways to it out of what a search has found: there are no others now. The port of an iPhone changes,
    /// and a network that we have left is no way any more. If it was not found at all, it may still be there.
    fn update(&mut self, found: &mut IndexMap<String, Vec<Endpoint>>) {
        let ways: Vec<Endpoint> = self.past.keys.clone().iter().filter_map(|key| found.shift_remove(key)).flatten().collect();
        if ways.is_empty() {
            return;
        }
        self.ways.retain(|way| ways.contains(way));
        self.add(ways);
        self.ways.sort_by_key(|way| way.awdl); // the local network is the faster way
    }

    /// Try the others first.
    fn put_last(&mut self, way: &Endpoint) {
        if let Some(at) = self.ways.iter().position(|w| w == way) {
            let way = self.ways.remove(at);
            self.ways.push(way);
        }
    }

    fn add(&mut self, ways: Vec<Endpoint>) {
        for way in ways {
            self.past.found_under(way.key());
            if self.ways.len() < MAX_WAYS && !self.ways.contains(&way) {
                self.ways.push(way);
            }
        }
    }
}

/// A device that is asked, on a thread of its own
struct Device {
    about: Mutex<About>,
    bell: Bell,
    /// Ends it: its connection, and the one that something is fetched over
    stop: Stop,
    fetch: Arc<Stop>,
}

impl Device {
    fn new(ways: Vec<Endpoint>, known: bool) -> Device {
        let mut about = About { name: shown_name(&ways[0].name), ways: Vec::new(), id: String::new(), ours: false, known, past: Past::default() };
        about.add(ways);
        Device { about: Mutex::new(about), bell: Bell::default(), stop: Stop::default(), fetch: Arc::default() }
    }

    fn end(&self) {
        self.stop.now();
        self.fetch.now();
        self.bell.ring();
    }
}

/// What was found under one name, and is left alone
struct No {
    until: f64,
    /// It said no; else it did not answer
    refused: bool,
    times: u32,
    /// Where it was
    at: Vec<SocketAddr>,
}

impl No {
    /// One that did not answer may do so at a new address.
    fn counts(&self, ways: &[Endpoint]) -> bool {
        self.until > now() && (self.refused || ways.iter().all(|way| self.at.contains(&way.at)))
    }
}

/// From a start to its stop. Its threads end by themselves, some time after the stop, and do nothing more.
struct Run {
    setup: Setup,
    over: AtomicBool,
    /// For the one that looks for devices
    bell: Bell,
    devices: Mutex<Vec<Arc<Device>>>,
    no: Mutex<HashMap<String, No>>,
    /// The user was asked about these: ID and name
    questions: Mutex<HashMap<String, String>>,
}

impl Run {
    fn is_over(&self) -> bool {
        self.over.load(Ordering::Acquire)
    }

    fn some(&self) -> bool {
        self.devices.hold().iter().any(|d| d.about.hold().ours)
    }

    /// Leave this device alone for a while.
    fn refuse(&self, device: &Device, refused: bool, pace: &Pace) {
        let (ways, most) = {
            let about = device.about.hold();
            (about.ways.clone(), if about.ours || about.known { SILENT_FOR.0 } else { SILENT_FOR.1 })
        };
        let mut by_key: HashMap<String, Vec<SocketAddr>> = HashMap::new();
        for way in ways {
            by_key.entry(way.key()).or_default().push(way.at);
        }
        let mut no = self.no.hold();
        for (key, at) in by_key {
            let times = no.get(&key).map_or(0, |n| n.times) + 1;
            let time = if refused { REFUSED_FOR } else { (pace.none.as_secs_f64() * f64::from(1 << times.min(8))).min(most) };
            no.insert(key, No { until: now() + time, refused, times, at });
        }
    }
}

struct State {
    run: Option<Arc<Run>>,
    /// Why there is none
    error: &'static str,
    /// When we last heard that something was copied nearby
    hint: f64,
    paused: bool,
    /// Devices that were here, by their ID
    past: HashMap<String, Past>,
    /// The user does not know them
    denied: HashSet<String>,
}

struct Shared {
    folder: PathBuf,
    board: Arc<dyn Board>,
    latest: Arc<Latest>,
    shelf: Shelf,
    told: Arc<dyn Told>,
    look: Box<dyn Look>,
    pace: Pace,
    /// Never held while something else is waited for. Before `Run::devices`, and that before `Device::about`.
    state: Mutex<State>,
    /// One copy at a time reaches the clipboard
    one: Mutex<()>,
}

impl Shared {
    /// Until the run is over
    fn scan(self: &Arc<Self>, run: &Arc<Run>) {
        while !run.is_over() {
            if !self.state.hold().paused {
                self.look_around(run);
            }
            run.bell.wait(if run.some() { self.pace.some } else { self.pace.none });
        }
    }

    fn look_around(self: &Arc<Self>, run: &Arc<Run>) {
        let mut found: IndexMap<String, Vec<Endpoint>> = IndexMap::new();
        for way in self.look.devices() {
            found.entry(way.key()).or_default().push(way);
        }
        // Those that were here before
        let known: HashSet<String> = self.state.hold().past.values().flat_map(|past| past.keys.iter().cloned()).collect();
        let left_alone: HashSet<String> = {
            let mut no = run.no.hold();
            no.retain(|_, n| n.until + REFUSED_FOR > now());
            found.iter().filter(|(key, ways)| no.get(*key).is_some_and(|n| n.counts(ways))).map(|(key, _)| key.clone()).collect()
        };
        let mut devices = run.devices.hold();
        devices.iter().for_each(|d| d.about.hold().update(&mut found));
        let mut strangers = devices.iter().map(|d| d.about.hold()).filter(|about| !about.ours && !about.known).count();
        for (key, ways) in found {
            if run.is_over() {
                return;
            }
            // The user's own are never too many, however many others there are
            let is_known = known.contains(&key);
            if !left_alone.contains(&key) && (is_known || strangers < MAX_STRANGERS) {
                strangers += usize::from(!is_known);
                let device = Arc::new(Device::new(ways, is_known));
                let (shared, on, its) = (self.clone(), run.clone(), device.clone());
                let started = thread::Builder::new().name("clip-apple".into()).spawn(move || {
                    let mut talk = Talk { shared: &shared, run: &on, device: &its, session: None, over: None, fresh: None };
                    if catch_unwind(AssertUnwindSafe(|| talk.go())).is_err() {
                        log::error!("asking an Apple device for its clipboard failed");
                        on.refuse(&its, false, &shared.pace);
                    }
                    drop(talk);
                    shared.left(&on, &its);
                });
                match started {
                    Ok(_) => devices.push(device),
                    Err(e) => return log::warn!("Asking an Apple device for its clipboard: {e}"),
                }
            }
        }
    }

    /// This device is over by itself, or another one has taken its place. One of the user's is looked for again
    /// soon: the computer may be on another network now.
    fn left(&self, run: &Run, device: &Arc<Device>) {
        let was = {
            let mut devices = run.devices.hold();
            let before = devices.len();
            devices.retain(|d| !Arc::ptr_eq(d, device));
            devices.len() < before
        };
        if was && self.remember(device) {
            run.bell.ring();
            self.told.state();
        }
    }

    /// For when it is back. False if it was not one of the user's.
    fn remember(&self, device: &Device) -> bool {
        let (id, past) = {
            let about = device.about.hold();
            if !about.ours {
                return false;
            }
            (about.id.clone(), about.past.clone())
        };
        self.state.hold().past.insert(id, past);
        true
    }

    /// One of the user's devices has answered for the first time. False if we already talk to it: a Mac is
    /// found on the local network and over AWDL, under two names. The local network is the faster way.
    fn meet(&self, run: &Run, device: &Arc<Device>) -> bool {
        let id = device.about.hold().id.clone();
        let past = self.state.hold().past.remove(&id);
        let mut devices = run.devices.hold();
        let twin = devices.iter().position(|d| !Arc::ptr_eq(d, device) && {
            let other = d.about.hold();
            other.ours && other.id == id
        });
        let mut mine = device.about.hold();
        let Some(twin) = twin else {
            mine.past.go_on(past.unwrap_or_default());
            mine.ours = true;
            return true;
        };
        let mut other = devices[twin].about.hold();
        if !other.ways[0].awdl || mine.ways[0].awdl {
            other.add(mine.ways.clone());
            return false;
        }
        // This one is better. It goes on where the other one was.
        mine.past.go_on(other.past.clone());
        mine.add(other.ways.clone());
        mine.ours = true;
        drop(other);
        drop(mine);
        devices.remove(twin).end();
        true
    }

    /// Whether this device may put something on the clipboard. None: the user has not said yet.
    fn may(&self, id: &str) -> Option<bool> {
        if self.state.hold().denied.contains(id) { Some(false) } else { allowed(&self.folder).contains_key(id).then_some(true) }
    }

    /// The same is on the clipboard already: it went from here to there, or came another way. What is here may be
    /// more than what comes back: a program's own form of it, or the files themselves.
    fn is_here(&self, copy: &Copied) -> bool {
        let there = self.board.selection();
        if there.mimes.is_empty() {
            return false;
        }
        if let Some(text) = &copy.text {
            return text.len() <= MAX_ECHO && self.board.read_text(&there, MAX_ECHO).as_ref() == Some(text);
        }
        let read = |mime, most| if there.has(mime) { self.board.read(&there, mime, most, SILENCE) } else { None };
        if !copy.files.is_empty() {
            return read(URI_LIST, MAX_ECHO).is_some_and(|list| same_files(&paths_of(&list), &copy.files, there.token().is_some()));
        }
        PICTURES.iter().any(|(_, mime)| match copy.content.get(*mime) {
            Some(Data::Ready(raw)) => read(mime, raw.len()).as_ref() == Some(&**raw),
            _ => false,
        })
    }

    fn run(&self) -> Option<Arc<Run>> {
        self.state.hold().run.clone()
    }
}

/// A copy that is not on the clipboard here yet
struct Fresh {
    key: Had,
    /// When it was made, as far as we know
    at: f64,
    /// How often it was fetched, and when the last time
    tries: u32,
    last: f64,
}

/// What came of fetching something
enum Got {
    Copy(Copied),
    /// It is to be tried again
    Later,
    /// Never. Why, for the user.
    Nothing(String),
}

/// The thread of a device
struct Talk<'a> {
    shared: &'a Shared,
    run: &'a Run,
    device: &'a Arc<Device>,
    session: Option<Session<'a>>,
    /// The way that the session goes, or the last one went
    over: Option<Endpoint>,
    fresh: Option<Fresh>,
}

impl Talk<'_> {
    fn go(&mut self) {
        const LONG: Duration = Duration::from_secs(86_400);
        let (device, pace) = (self.device, &self.shared.pace);
        let mut fails = 0;
        while !device.stop.is_set() {
            if self.shared.state.hold().paused {
                self.session = None;
                device.bell.wait(LONG);
                continue;
            }
            let old = self.session.is_some();
            let e = match self.turn() {
                Ok(wait) => {
                    fails = 0;
                    device.bell.wait(wait);
                    continue;
                }
                Err(e) => e,
            };
            self.session = None;
            let mut about = device.about.hold();
            log::debug!("{}: {e}", about.name);
            match e {
                Fault::Stopped => return,
                // It takes one connection from us. A search that finds it a second time may have ended this one.
                Fault::Other(_) if old => continue,
                Fault::Refused(_) if !about.ours && !about.known => {
                    drop(about);
                    return self.run.refuse(device, true, pace);
                }
                _ => {}
            }
            fails += 1;
            let most = if about.ours { FAILS.0 } else { FAILS.1 };
            if fails >= most {
                drop(about);
                return self.run.refuse(device, false, pace);
            }
            about.ways.rotate_left(1);
            drop(about);
            device.bell.wait(pace.again * (1 << (fails - 1)));
        }
    }

    /// Ask it once. The answer is how long to wait until the next time.
    fn turn(&mut self) -> Result<Duration, Fault> {
        let (shared, pace) = (self.shared, &self.shared.pace);
        let (way, id, ours) = {
            let about = self.device.about.hold();
            (about.ways[0].clone(), about.id.clone(), about.ours)
        };
        if !ours && !id.is_empty() {
            match shared.may(&id) {
                None => return Ok(pace.idle), // the user was asked
                Some(false) => return Err(Fault::Refused("the user does not know it".into())),
                Some(true) => {}
            }
        }
        let before = now();
        if self.session.as_ref().is_some_and(|s| s.answered.elapsed() > QUIET) {
            self.session = None;
        }
        let new = self.session.is_none();
        let session = match &mut self.session {
            Some(session) => session,
            none => {
                let session = Session::open(way.at, &self.run.setup.me, &computer_name(), &self.device.stop)?;
                self.over = Some(way);
                none.insert(session)
            }
        };
        let answer = session.clipboard()?;
        if new && !self.welcome()? {
            self.session = None;
            return Ok(pace.idle);
        }
        let board = answer.and_then(|raw| Pasteboard::read(&raw).inspect_err(|e| log::debug!("An unreadable clipboard: {e}")).ok());
        self.take(board.unwrap_or_default(), before)?;
        let mut about = self.device.about.hold();
        about.past.heard = before;
        Ok(if before - about.past.used < ACTIVE_FOR { pace.active } else { pace.idle })
    }

    /// Who is it that has answered? False: the user is to say whether it is theirs.
    fn welcome(&mut self) -> Result<bool, Fault> {
        let Some(session) = &self.session else { return Ok(false) };
        let (name, proven) = (session.peer_name.clone().unwrap_or_default(), session.proven);
        let said = session.peer_id.clone().unwrap_or_else(|| name.clone());
        let id = match &said[..] {
            // It has proven that it is the user's: that is enough, whatever it is called
            "" if proven => self.over.as_ref().map(Endpoint::key).unwrap_or_default(),
            "" => return Err(Error::bad("it does not say who it is").into()),
            said => said.into(),
        };
        let may = if proven { Some(true) } else { self.shared.may(&id) };
        {
            let mut about = self.device.about.hold();
            if about.ours {
                // Anybody can say that they are found under the same name
                let same = may == Some(true) && (about.id == id || said.is_empty());
                return if same { Ok(true) } else { Err(Error::bad("another device answers there").into()) };
            }
            about.id = id.clone();
            if !name.is_empty() {
                about.name = name.clone();
            }
        }
        match may {
            Some(true) => {
                if !self.shared.meet(self.run, self.device) {
                    return Err(Fault::Stopped);
                }
                let keys = self.device.about.hold().past.keys.clone();
                self.run.no.hold().retain(|key, _| !keys.contains(key));
                self.shared.told.state();
                Ok(true)
            }
            Some(false) => Err(Fault::Refused("the user does not know it".into())),
            None => {
                let mut questions = self.run.questions.hold();
                if questions.len() >= MAX_QUESTIONS && !questions.contains_key(&id) {
                    return Err(Error::bad("too many devices that nobody knows").into());
                }
                let asked = questions.insert(id.clone(), name.clone()).is_some();
                drop(questions);
                if !asked {
                    self.shared.told.allow(&id, &name);
                }
                Ok(false)
            }
        }
    }

    /// What it has on its clipboard. It was asked at that time.
    fn take(&mut self, board: Pasteboard, asked: f64) -> Result<(), Fault> {
        let (shared, device) = (self.shared, self.device);
        let (past, name) = {
            let about = device.about.hold();
            (about.past.clone(), about.name.clone())
        };
        let key = board.generation();
        let done = || {
            device.about.hold().past.had = Some(key);
            Ok(())
        };
        if past.had == Some(key) || key.is_none() {
            return done();
        }
        if self.fresh.as_ref().is_none_or(|fresh| fresh.key != key) {
            let hint = shared.state.hold().hint;
            let hinted = asked - hint < HINT_FOR;
            if asked - past.heard > BLIND && !hinted {
                // Copied while we could not hear it. Leave what is here, if it may be newer.
                let newer = past.had.is_none() || shared.latest.at() > past.heard;
                if newer && !shared.board.selection().mimes.is_empty() {
                    return done();
                }
            }
            let at = if hinted && hint > past.heard { hint.min(asked) } else { asked };
            self.fresh = Some(Fresh { key, at, tries: 0, last: 0.0 });
        }
        device.about.hold().past.used = asked;
        let copy = if board.elsewhere {
            match self.fetch(&board, if name.is_empty() { "Your device" } else { &name })? {
                Got::Copy(copy) => Some(copy),
                Got::Later => return Ok(()),
                Got::Nothing(why) => {
                    shared.told.notice(&why);
                    None
                }
            }
        } else {
            read_copy(&board, &[])
        };
        let at = self.fresh.as_ref().map_or(asked, |fresh| fresh.at);
        let mut put = None;
        if let Some(mut copy) = copy {
            let _one = shared.one.hold();
            if device.stop.is_set() {
                return Err(Fault::Stopped);
            }
            if !shared.is_here(&copy) {
                match shared.latest.put(at, || shared.board.offer(copy.content)) {
                    Ok(Some(_)) => {
                        put = Some(copy.what);
                        copy.folder.0 = None;
                        shared.shelf.prune();
                    }
                    Ok(None) => {}
                    Err(e) => {
                        // It will be tried again: this is not marked as done
                        log::warn!("What was copied on {name}: {e}");
                        return Ok(());
                    }
                }
            }
        }
        self.fresh = None;
        if let Some(what) = put {
            log::info!("The clipboard of {}: {}", if name.is_empty() { "a device" } else { &name }, if board.elsewhere { "picture or files" } else { &what });
            shared.told.copied(&name, &what);
        }
        done()
    }

    /// Fetch what is too long to come with the answer.
    fn fetch(&mut self, board: &Pasteboard, who: &str) -> Result<Got, Fault> {
        let shared = self.shared;
        let never = |why: String| -> Result<Got, Fault> { Ok(Got::Nothing(why)) };
        let Some(tls) = &self.run.setup.tls else {
            return never(format!("{who} has something to paste that needs the certificate for pictures and files"));
        };
        let size = board.size as u64;
        if size > MAX_FETCH {
            return never(format!("What was copied on {who} is too large ({} MB). Send it with AirDrop instead.", size / 1_000_000));
        }
        if !shared.shelf.room(size) {
            return never(format!("There is no room on the disk for what was copied on {who}"));
        }
        let Some(fresh) = &mut self.fresh else { return Ok(Got::Later) };
        if fresh.tries > 0 && now() - fresh.last < shared.pace.fetch.as_secs_f64() {
            return Ok(Got::Later);
        }
        (fresh.tries, fresh.last) = (fresh.tries + 1, now());
        let last = fresh.tries >= FETCH_TRIES;
        let useless = |e: &dyn std::fmt::Display| {
            log::info!("{who}: {e}");
            never(format!("What was copied on {who} cannot be pasted here"))
        };
        let note = match Note::read(board) {
            Ok(note) => note,
            Err(e) => return useless(&e),
        };
        // Where it has said who it is. Anybody can be at the other ways.
        let Some(way) = self.over.clone() else { return Ok(Got::Later) };
        let copy = shared.shelf.new_box().map_err(Fault::from).and_then(|folder| {
            let mut its = Folder(Some(folder.clone()));
            let fetch = Fetch { tls: tls.clone(), folder: &folder, most: MAX_FETCH, room: &|size| shared.shelf.room(size), stop: &self.device.fetch };
            let to = shared.look.stream(&note.name, &way).ok_or_else(|| Error::bad("the contents are not where they should be"))?;
            let got = fetch.run(board, &note, to)?;
            let copy = read_copy(&got.board, &got.files).map(|mut copy| {
                if !copy.files.is_empty() {
                    copy.folder = std::mem::take(&mut its); // else there is nothing in it
                }
                copy
            });
            Ok((copy, got.missing))
        });
        match copy {
            Ok((Some(copy), missing)) => {
                if missing > 0 {
                    shared.told.notice(&format!("Not all of what was copied on {who} could be fetched"));
                }
                Ok(Got::Copy(copy))
            }
            Err(Fault::Stopped) => Err(Fault::Stopped),
            Err(Fault::Refused(why)) => useless(&why),
            Ok((None, 0)) => useless(&"nothing that can be pasted here"),
            Ok((None, _)) if last => never(format!("What was copied on {who} could not be fetched")),
            Err(Fault::Other(e)) if last => {
                log::info!("Fetching what was copied on {who}: {e}");
                never(format!("What was copied on {who} could not be fetched"))
            }
            Err(Fault::Other(e)) => {
                log::info!("Fetching what was copied on {who}: {e}. It will be tried again.");
                // It may be in reach over another way only. It has to say who it is there, too.
                let mut about = self.device.about.hold();
                if about.ways.len() > 1 {
                    about.put_last(&way);
                    self.session = None;
                }
                Ok(Got::Later)
            }
            Ok((None, _)) => Ok(Got::Later),
        }
    }
}

// -------------------------------------------------------------------------------------------------- for the hub

/// The clipboards of the user's Apple devices, on this one. When it is dropped it is stopped.
pub struct Apple(Arc<Shared>);

impl Apple {
    /// `folder` has the identity (see `import`), `shelf` is for files that were copied. Nothing happens before
    /// `start`.
    pub fn new(folder: &Path, board: Arc<dyn Board>, latest: Arc<Latest>, shelf: &Path, told: Arc<dyn Told>, look: Box<dyn Look>) -> Apple {
        Self::with(folder, board, latest, shelf, told, look, PACE)
    }

    fn with(folder: &Path, board: Arc<dyn Board>, latest: Arc<Latest>, shelf: &Path, told: Arc<dyn Told>, look: Box<dyn Look>, pace: Pace) -> Apple {
        let state = State { run: None, error: "", hint: f64::NEG_INFINITY, paused: false, past: HashMap::new(), denied: HashSet::new() };
        Apple(Arc::new(Shared { folder: folder.into(), board, latest, shelf: Shelf::new(shelf), told, look, pace, state: Mutex::new(state), one: Mutex::default() }))
    }

    /// False if it is not set up: `status` says why. Nothing changes if it runs already; new files in the
    /// folder count after a `stop`.
    pub fn start(&self) -> bool {
        let shared = &self.0;
        if self.running() {
            return true;
        }
        let setup = match Setup::read(&shared.folder) {
            Ok(setup) => setup,
            Err(why) => {
                shared.state.hold().error = why;
                return false;
            }
        };
        shared.shelf.clear();
        let run = Arc::new(Run {
            setup, over: AtomicBool::new(false), bell: Bell::default(), devices: Mutex::default(), no: Mutex::default(), questions: Mutex::default(),
        });
        let (scanner, on) = (shared.clone(), run.clone());
        if let Err(e) = thread::Builder::new().name("clip-scan".into()).spawn(move || scanner.scan(&on)) {
            log::warn!("Looking for Apple devices: {e}");
            return false;
        }
        let mut state = shared.state.hold();
        (state.run, state.error) = (Some(run), "");
        true
    }

    /// After this nothing is put on the clipboard any more.
    pub fn stop(&self) {
        let run = {
            let mut state = self.0.state.hold();
            state.error = "";
            state.run.take()
        };
        let Some(run) = run else { return };
        run.over.store(true, Ordering::Release);
        run.bell.ring();
        let devices = std::mem::take(&mut *run.devices.hold());
        for device in &devices {
            self.0.remember(device);
            device.end();
        }
        drop(self.0.one.hold()); // what is being put there now is there then
    }

    pub fn running(&self) -> bool {
        self.0.state.hold().run.is_some()
    }

    /// While the screen is locked there is nobody to paste. After that all are asked at once.
    pub fn pause(&self, paused: bool) {
        let run = {
            let mut state = self.0.state.hold();
            if std::mem::replace(&mut state.paused, paused) == paused {
                return;
            }
            state.run.clone()
        };
        if let Some(run) = run.filter(|_| !paused) {
            run.bell.ring();
            run.devices.hold().iter().for_each(|d| d.bell.ring());
        }
    }

    /// Something was copied nearby, as Bluetooth has it: ask now instead of at the next turn.
    pub fn hint(&self) {
        let at = now();
        let run = {
            let mut state = self.0.state.hold();
            state.hint = at;
            state.run.clone()
        };
        let Some(run) = run else { return };
        for device in run.devices.hold().iter() {
            device.about.hold().past.used = at;
            device.bell.ring();
        }
        // It may be one that did not answer the last time
        run.no.hold().retain(|_, no| no.refused);
        run.bell.ring();
    }

    /// The answer to `Told::allow`: is this device one of the user's? A yes is remembered; a no counts until
    /// the program ends.
    pub fn allow(&self, id: &str, yes: bool) -> Result<()> {
        let run = self.0.run();
        let name = run.as_ref().and_then(|run| run.questions.hold().remove(id)).unwrap_or_default();
        if yes {
            allow(&self.0.folder, id, &name)?;
            self.0.state.hold().denied.remove(id);
        } else {
            let mut state = self.0.state.hold();
            state.denied.insert(id.into());
            state.past.remove(id); // it was not theirs, or is not any more
        }
        if let Some(run) = run {
            run.devices.hold().iter().for_each(|d| d.bell.ring());
        }
        Ok(())
    }

    /// The names of those that are here
    pub fn devices(&self) -> Vec<String> {
        let Some(run) = self.0.run() else { return Vec::new() };
        let devices = run.devices.hold();
        devices.iter().map(|d| d.about.hold()).filter(|about| about.ours)
            .map(|about| if about.name.is_empty() { "a device".into() } else { about.name.clone() }).collect()
    }

    /// One line for the user
    pub fn status(&self) -> String {
        let (run, error) = {
            let state = self.0.state.hold();
            (state.run.clone(), state.error)
        };
        let Some(run) = run else {
            let mut letters = error.chars();
            return letters.next().map_or("Off".into(), |first| first.to_uppercase().chain(letters).collect());
        };
        let (names, warning) = (self.devices(), run.setup.warning);
        match (names.is_empty(), warning) {
            (true, "") => "Looking for your devices".into(),
            (true, warning) => warning.into(),
            (false, "") => format!("From {}", names.join(", ")),
            (false, warning) => format!("From {}. {warning}", names.join(", ")),
        }
    }
}

impl Drop for Apple {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::clip::copy::{PNG, TEXT};
    use crate::clip::data::{GNOME_FILES, SECRET_MIME, URI_LIST, paths_of};
    use crate::clip::testing::{Desk, Ear};
    use crate::clip::wait_for;
    use crate::companion::bulk::tests::{Holder, a_file, archive, board_archive, note_for};
    use crate::companion::session::tests::{Fake, identity_files};
    use crate::util::TempDir;
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc::{Receiver, channel};

    const FAST: Pace = Pace {
        active: Duration::from_millis(5), idle: Duration::from_millis(5), none: Duration::from_millis(20), some: Duration::from_millis(20),
        again: Duration::from_millis(2), fetch: Duration::from_millis(10),
    };

    /// What can be found nearby
    #[derive(Clone, Default)]
    pub(crate) struct Air {
        devices: Arc<Mutex<Vec<Endpoint>>>,
        /// Where contents are fetched: on the local network, and over AWDL
        stream: Arc<Mutex<[Option<SocketAddr>; 2]>>,
        /// How often somebody has looked
        looks: Arc<AtomicUsize>,
    }

    impl Air {
        pub(crate) fn add(&self, fake: &Fake, name: &str, awdl: bool) {
            self.devices.hold().push(Endpoint { at: fake.at, awdl, name: name.into(), host: format!("{name}.local").to_lowercase() });
        }
    }

    impl Look for Air {
        fn devices(&self) -> Vec<Endpoint> {
            self.looks.fetch_add(1, Ordering::AcqRel);
            self.devices.hold().clone()
        }

        fn stream(&self, name: &str, on: &Endpoint) -> Option<SocketAddr> {
            assert_eq!(name, "x");
            self.stream.hold()[usize::from(on.awdl)]
        }
    }

    /// An archive of a clipboard with these things: types and contents
    pub(crate) fn things(items: &[&[(&str, &[u8])]]) -> Vec<u8> {
        let mut contents = Vec::new();
        let items: Vec<Vec<Kind>> = items.iter().map(|item| item.iter().map(|(uti, raw)| {
            let offset = contents.len();
            contents.extend_from_slice(raw);
            Kind { uti: uti.to_string(), offset, size: raw.len(), ..Kind::default() }
        }).collect()).collect();
        board_archive(&items, &contents, contents.len())
    }

    pub(crate) fn text(text: &str) -> Vec<u8> {
        things(&[&[("public.utf8-plain-text", text.as_bytes())]])
    }

    struct Rig {
        dir: TempDir,
        desk: Arc<Desk>,
        latest: Arc<Latest>,
        air: Air,
        apple: Apple,
        said: Receiver<String>,
        fakes: Vec<Arc<Fake>>,
    }

    /// The devices are the user's
    fn rig(fakes: &[&Arc<Fake>]) -> Rig {
        rig_at(fakes, FAST)
    }

    fn rig_at(fakes: &[&Arc<Fake>], pace: Pace) -> Rig {
        let (dir, desk, latest, air, (say, said)) = (TempDir::new(), Arc::new(Desk::default()), Arc::new(Latest::default()), Air::default(), channel());
        identity_files(&dir.path().join("id"), &fakes.iter().map(|f| &***f).collect::<Vec<_>>());
        let apple = Apple::with(&dir.path().join("id"), desk.clone(), latest.clone(), &dir.path().join("shelf"), Arc::new(Ear::new(say)), Box::new(air.clone()), pace);
        Rig { dir, desk, latest, air, apple, said, fakes: fakes.iter().map(|f| Arc::clone(f)).collect() }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            self.apple.stop();
            self.fakes.iter().for_each(|f| f.end());
        }
    }

    impl Rig {
        fn copy_here(&self, text: &str) {
            let selection = self.desk.copy(text_content(text));
            self.latest.copied(selection.at);
        }

        fn run(&self) -> Arc<Run> {
            self.apple.0.run().unwrap()
        }

        /// The ways to the one device that is here: whether over AWDL
        fn ways(&self) -> Vec<bool> {
            let run = self.run();
            let devices = run.devices.hold();
            if let [device] = &devices[..] { device.about.hold().ways.iter().map(|way| way.awdl).collect() } else { Vec::new() }
        }

        fn wait_text(&self, text: &str) {
            wait_for(text, || self.desk.text() == text);
        }

        fn with_certificate(&self) -> Cert {
            let made = rcgen::generate_simple_self_signed(vec!["me".into()]).unwrap();
            fs::write(self.dir.path().join("id").join(KEY_FILES[0]), made.cert.pem()).unwrap();
            fs::write(self.dir.path().join("id").join(KEY_FILES[1]), made.signing_key.serialize_pem()).unwrap();
            Cert::parse(made.cert.pem().as_bytes(), made.signing_key.serialize_pem().as_bytes()).unwrap()
        }

        /// Serve this, for as many callers as there are holders
        fn serve(&self, cert: &Cert, holders: Vec<Holder>) -> thread::JoinHandle<()> {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            *self.air.stream.hold() = [Some(l.local_addr().unwrap()); 2];
            let cert = cert.chain[0].to_vec();
            thread::spawn(move || holders.into_iter().for_each(|h| {
                let _ = h.serve(l.try_clone().unwrap(), cert.clone()).join();
            }))
        }
    }

    /// Until each was asked twice more: what it had then is dealt with
    fn settle(fakes: &[&Arc<Fake>]) {
        for f in fakes {
            let n = f.count(|f| &f.asked);
            wait_for("two questions", || f.count(|f| &f.asked) >= n + 2);
        }
    }

    #[test]
    fn copies_arrive() {
        let mac = Fake::start("My Mac", Some(text("one")));
        let rig = rig(&[&mac]);
        rig.air.add(&mac, "Studio", false);
        assert!(rig.apple.start() && rig.apple.start());
        rig.wait_text("one");
        assert_eq!(rig.said.recv().unwrap(), "text from My Mac");
        settle(&[&mac]);
        assert_eq!((rig.desk.offers(), mac.count(|f| &f.calls)), (1, 1));
        mac.copy(text("two"));
        rig.wait_text("two");
        assert_eq!((rig.apple.devices(), rig.apple.status()), (vec!["My Mac".to_string()], "From My Mac. Only text: the certificate for pictures and files is missing".into()));
        rig.apple.stop();
        wait_for("end of the connection", || mac.count(|f| &f.open) == 0);
        assert_eq!((rig.apple.status(), rig.apple.devices().len()), ("Off".into(), 0));
        // What it had then is not news after a pause; what it has got since is
        mac.copy(text("three"));
        rig.apple.start();
        rig.wait_text("three");
    }

    #[test]
    fn an_older_copy_does_not_replace_a_newer_one() {
        let mac = Fake::start("My Mac", Some(text("old")));
        let rig = rig(&[&mac]);
        rig.air.add(&mac, "Studio", false);
        rig.copy_here("mine");
        rig.apple.start();
        wait_for("device", || !rig.apple.devices().is_empty());
        settle(&[&mac]);
        assert_eq!(rig.desk.text(), "mine");
        mac.copy(text("new"));
        rig.wait_text("new");
        // What we sent there does not come back
        rig.copy_here("from here");
        mac.copy(text("from here"));
        settle(&[&mac]);
        assert_eq!((rig.desk.text(), rig.desk.offers()), ("from here".into(), 1));
    }

    #[test]
    fn a_hint_says_that_it_is_new() {
        let mac = Fake::start("My Mac", Some(text("just now")));
        let rig = rig(&[&mac]);
        rig.copy_here("mine");
        rig.apple.start();
        rig.apple.hint();
        rig.air.add(&mac, "Studio", false);
        rig.wait_text("just now");
    }

    #[test]
    fn a_phone_that_was_locked() {
        let phone = Fake::start("Phone", Some(text("one")));
        let rig = rig(&[&phone]);
        rig.air.add(&phone, "Phone", true);
        rig.apple.start();
        rig.wait_text("one");
        phone.lock();
        wait_for("end", || rig.apple.devices().is_empty());
        rig.copy_here("mine");
        phone.unlock();
        wait_for("return", || !rig.apple.devices().is_empty());
        settle(&[&phone]);
        assert_eq!(rig.desk.text(), "mine");
        phone.copy(text("two"));
        rig.wait_text("two");
    }

    #[test]
    fn devices_of_others() {
        let (tv, mac) = (Fake::start("TV", Some(text("no"))), Fake::start("My Mac", Some(text("hello"))));
        tv.set(|s| s.no = Some(2));
        let rig = rig(&[&mac]);
        rig.air.add(&tv, "TV", false);
        rig.air.add(&mac, "Studio", false);
        rig.apple.start();
        rig.wait_text("hello");
        settle(&[&mac, &mac, &mac]);
        rig.apple.hint();
        settle(&[&mac, &mac, &mac]);
        assert_eq!((tv.count(|f| &f.calls), rig.apple.devices()), (1, vec!["My Mac".to_string()]));
        tv.end();
    }

    /// The public key of this one is not among the user's: anybody could say that it is
    #[test]
    fn one_that_cannot_prove_it() {
        let phone = Fake::start("Phone", Some(text("hello")));
        let rig = rig(&[]);
        rig.air.add(&phone, "Phone", true);
        rig.apple.start();
        assert_eq!(rig.said.recv().unwrap(), "Phone Phone-ID?");
        thread::sleep(Duration::from_millis(100));
        assert_eq!((rig.apple.devices().len(), rig.desk.offers(), phone.count(|f| &f.calls)), (0, 0, 1));
        assert!(rig.said.try_recv().is_err(), "one question is enough");
        rig.apple.allow("Phone-ID", true).unwrap();
        rig.wait_text("hello");
        assert_eq!(allowed(&rig.dir.path().join("id")), HashMap::from([("Phone-ID".into(), "Phone".into())]));

        // Another one under its name is another one
        let rogue = Fake::start("Phone", Some(text("bad")));
        rogue.set(|s| s.id = "R-ID".into());
        rig.air.add(&rogue, "Phone2", true);
        assert_eq!(rig.said.recv().unwrap(), "text from Phone");
        assert_eq!(rig.said.recv().unwrap(), "Phone R-ID?");
        rig.apple.allow("R-ID", false).unwrap();
        wait_for("end", || rogue.count(|f| &f.open) == 0);
        settle(&[&phone]);
        assert_eq!(rig.desk.text(), "hello");
        // Nor does it help to take the place of the first one
        rig.air.devices.hold().iter_mut().for_each(|e| e.at = rogue.at);
        let run = rig.apple.0.run().unwrap();
        wait_for("new address", || run.devices.hold().iter().any(|d| d.about.hold().ways[0].at == rogue.at));
        let asked = rogue.count(|f| &f.asked);
        phone.lock();
        wait_for("questions", || rogue.count(|f| &f.asked) >= asked + 2);
        thread::sleep(Duration::from_millis(30));
        assert_eq!((rig.desk.text(), rig.desk.offers()), ("hello".into(), 1));
        phone.end();
        rogue.end();
    }

    /// The user has another identity now, and does not know this device any more
    #[test]
    fn one_that_was_theirs() {
        let phone = Fake::start("Phone", Some(text("hello")));
        let rig = rig(&[]);
        allow(&rig.dir.path().join("id"), "Phone-ID", "Phone").unwrap();
        rig.air.add(&phone, "Phone", true);
        rig.apple.start();
        rig.wait_text("hello");
        assert_eq!(rig.said.recv().unwrap(), "text from Phone");
        rig.apple.stop();
        fs::remove_file(rig.dir.path().join("id").join(ALLOWED)).unwrap();
        rig.apple.start();
        assert_eq!(rig.said.recv().unwrap(), "Phone Phone-ID?");
        rig.apple.allow("Phone-ID", false).unwrap();
        let run = rig.run();
        wait_for("a no that counts", || run.no.hold().get("phone.local").is_some_and(|no| no.refused));
    }

    #[test]
    fn one_mac_found_twice() {
        let mac = Fake::start("My Mac", Some(text("hello")));
        let rig = rig(&[&mac]);
        rig.air.add(&mac, "CLink-1", true);
        rig.apple.start();
        rig.wait_text("hello");
        rig.air.add(&mac, "Studio", false);
        let run = rig.apple.0.run().unwrap();
        wait_for("better way", || {
            let devices = run.devices.hold();
            let about = devices.first().map(|d| d.about.hold());
            devices.len() == 1 && about.is_some_and(|a| a.ways.len() == 2 && !a.ways[0].awdl && a.ours)
        });
        wait_for("single connection", || mac.count(|f| &f.open) == 1);
        settle(&[&mac]);
        assert_eq!((rig.desk.offers(), rig.apple.devices().len(), mac.count(|f| &f.open)), (1, 1, 1));
        mac.copy(text("two"));
        rig.wait_text("two");
    }

    /// The computer leaves the network. The Mac is still in reach, over AWDL.
    #[test]
    fn a_way_that_is_gone() {
        let mac = Fake::start("My Mac", Some(text("one")));
        let rig = rig(&[&mac]);
        rig.air.add(&mac, "Studio", false);
        rig.air.add(&mac, "CLink-1", true);
        rig.apple.start();
        rig.wait_text("one");
        wait_for("both ways", || rig.ways() == [false, true]);
        let gone = rig.air.devices.hold().remove(0);
        wait_for("the one that is left", || rig.ways() == [true]);
        // And back: it is the same device, without another connection
        let calls = mac.count(|f| &f.calls);
        rig.air.devices.hold().push(gone);
        wait_for("both ways", || rig.ways() == [false, true]);
        assert_eq!(mac.count(|f| &f.calls), calls);
        // A search that finds nothing at all says nothing: it may have been lost
        let all = std::mem::take(&mut *rig.air.devices.hold());
        let looks = rig.air.looks.load(Ordering::Acquire);
        wait_for("two searches", || rig.air.looks.load(Ordering::Acquire) > looks + 2);
        assert_eq!(rig.ways(), [false, true]);
        *rig.air.devices.hold() = all;
    }

    /// It has left the network, and that is not known yet
    #[test]
    fn a_file_comes_over_the_other_way() {
        let mac = Fake::start("My Mac", Some(text("one")));
        let rig = rig(&[&mac]);
        let cert = rig.with_certificate();
        rig.air.add(&mac, "Studio", false);
        rig.air.add(&mac, "CLink-1", true);
        rig.apple.start();
        rig.wait_text("one");
        assert_eq!(rig.said.recv().unwrap(), "text from My Mac");
        wait_for("both ways", || rig.ways() == [false, true]);
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        for (size, name, dead) in [(5000, "a.txt", None), (5001, "b.txt", Some(closed))] {
            let serving = rig.serve(&cert, vec![holder(size, name, b"content")]);
            rig.air.stream.hold()[0] = dead;
            mac.copy(large(size));
            assert_eq!(rig.said.recv().unwrap(), format!("{name} from My Mac"), "{dead:?}");
            serving.join().unwrap();
        }
    }

    /// Anybody can say that they are found under the same name. What they have does not get here.
    #[test]
    fn a_file_does_not_come_from_another_one() {
        let (mac, other) = (Fake::start("My Mac", Some(text("one"))), Fake::start("Other", Some(text("no"))));
        let rig = rig(&[&mac]);
        rig.with_certificate();
        rig.air.add(&mac, "Studio", false);
        rig.air.add(&other, "Studio", true);
        rig.apple.start();
        rig.wait_text("one");
        assert_eq!(rig.said.recv().unwrap(), "text from My Mac");
        wait_for("both ways", || rig.ways().len() == 2);
        let theirs = TcpListener::bind("127.0.0.1:0").unwrap();
        theirs.set_nonblocking(true).unwrap();
        *rig.air.stream.hold() = [None, Some(theirs.local_addr().unwrap())];
        mac.copy(large(5000));
        assert_eq!(rig.said.recv().unwrap(), "What was copied on My Mac could not be fetched");
        assert!(theirs.accept().is_err(), "it was asked for the contents");
        assert_eq!(rig.desk.text(), "one");
    }

    #[test]
    fn one_that_goes_and_comes_is_not_left_alone_for_longer() {
        let phone = Fake::start("Phone", Some(text("one")));
        let rig = rig(&[&phone]);
        rig.air.add(&phone, "Phone", true);
        rig.apple.start();
        rig.wait_text("one");
        for _ in 0..3 {
            phone.lock();
            wait_for("end", || rig.apple.devices().is_empty());
            phone.unlock();
            wait_for("return", || !rig.apple.devices().is_empty());
        }
        let run = rig.run();
        wait_for("a clean slate", || run.no.hold().is_empty());
        // However often it fails
        let device = run.devices.hold()[0].clone();
        for _ in 0..9 {
            run.refuse(&device, false, &PACE);
        }
        let left = run.no.hold()["phone.local"].until - now();
        assert!((29.0..=60.0).contains(&left), "{left}");
    }

    /// The port of an iPhone is a new one each time
    #[test]
    fn a_new_address_is_tried_at_once() {
        let (phone, again) = (Fake::start("Phone", Some(text("one"))), Fake::start("Phone", Some(text("two"))));
        let rig = rig(&[&phone, &again]);
        rig.air.add(&phone, "Phone", true);
        rig.apple.start();
        rig.wait_text("one");
        phone.lock();
        wait_for("end", || !rig.run().no.hold().is_empty());
        rig.run().no.hold().values_mut().for_each(|no| no.until += 1000.0);
        let calls = phone.count(|f| &f.calls);
        thread::sleep(Duration::from_millis(100));
        assert_eq!(phone.count(|f| &f.calls), calls, "where it did not answer it is left alone");
        rig.air.devices.hold()[0].at = again.at;
        rig.wait_text("two");
    }

    /// The next search is not far away then
    #[test]
    fn one_that_is_gone_is_looked_for() {
        let phone = Fake::start("Phone", Some(text("one")));
        let rig = rig_at(&[&phone], Pace { some: Duration::from_secs(3600), ..FAST });
        rig.air.add(&phone, "Phone", true);
        rig.apple.start();
        rig.wait_text("one");
        phone.lock();
        wait_for("end", || rig.apple.devices().is_empty());
        phone.copy(text("two"));
        phone.unlock();
        rig.wait_text("two");
    }

    /// Everybody nearby can say that they are devices, and say nothing more
    #[test]
    fn strangers_do_not_take_its_place() {
        let phone = Fake::start("Phone", Some(text("one")));
        let rig = rig(&[&phone]);
        rig.air.add(&phone, "Phone", true);
        rig.apple.start();
        rig.wait_text("one");
        phone.lock();
        wait_for("end", || rig.apple.devices().is_empty());
        rig.air.devices.hold().clear();
        let quiet = TcpListener::bind("127.0.0.1:0").unwrap();
        for n in 0..40 {
            rig.air.devices.hold().push(Endpoint { at: quiet.local_addr().unwrap(), awdl: false, name: format!("n{n}"), host: format!("n{n}.local") });
        }
        let run = rig.run();
        wait_for("strangers", || run.devices.hold().len() >= MAX_STRANGERS);
        assert_eq!(run.devices.hold().len(), MAX_STRANGERS);
        rig.air.add(&phone, "Phone", true);
        phone.copy(text("two"));
        phone.unlock();
        rig.wait_text("two");
    }

    #[test]
    fn one_that_does_not_say_who_it_is() {
        let (mac, other) = (Fake::start("", Some(text("hello"))), Fake::start("", Some(text("no"))));
        mac.set(|s| s.id.clear());
        other.set(|s| s.id.clear());
        let rig = rig(&[&mac]);
        rig.air.add(&other, "Other", false);
        rig.apple.start();
        let run = rig.run();
        wait_for("end", || run.no.hold().get("other.local").is_some_and(|no| !no.refused));
        // This one has proven that it is the user's, and that is enough
        rig.air.add(&mac, "Studio", false);
        rig.wait_text("hello");
        assert_eq!((rig.apple.devices(), rig.said.recv().unwrap()), (vec!["Studio".into()], "text from Studio".into()));
        mac.copy(text("two"));
        rig.wait_text("two");
        other.end();
    }

    #[test]
    fn two_with_one_name() {
        let (a, b) = (Fake::start("iPhone", None), Fake::start("iPhone", None));
        b.set(|s| s.id = "b".into());
        let rig = rig(&[&a, &b]);
        rig.air.add(&a, "p1", true);
        rig.air.add(&b, "p2", true);
        rig.apple.start();
        wait_for("both", || rig.apple.devices().len() == 2);
        a.copy(text("from a"));
        rig.wait_text("from a");
        b.copy(text("from b"));
        rig.wait_text("from b");
    }

    /// A picture and files that went from here to there do not come back in the place of what is here
    #[test]
    fn what_is_here_already_stays() {
        let mac = Fake::start("My Mac", None);
        let rig = rig(&[&mac]);
        let cert = rig.with_certificate();
        rig.air.add(&mac, "Studio", false);
        rig.apple.start();
        wait_for("device", || !rig.apple.devices().is_empty());
        let here = |content: Content| rig.latest.copied(rig.desk.copy(content).at);
        let mut picture = image_content(PNG, b"picture".to_vec().into());
        picture.insert("application/x-layers".into(), b"more".to_vec().into());
        here(picture);
        mac.copy(things(&[&[("public.tiff", b"other"), ("public.png", b"picture")]]));
        settle(&[&mac]);
        assert_eq!(rig.desk.offers(), 0);
        mac.copy(things(&[&[("public.png", b"another")]]));
        wait_for("another", || rig.desk.offers() == 1);
        assert_eq!(rig.said.recv().unwrap(), "picture from My Mac");

        let file = rig.dir.path().join("a.txt");
        fs::write(&file, "content").unwrap();
        here(files_content(std::slice::from_ref(&file), true, true));
        let shelf = || fs::read_dir(rig.dir.path().join("shelf")).map_or(0, Iterator::count);
        for (n, (name, data, new)) in [("a.txt", "content", false), ("a.txt", "CONTENT", true), ("b.txt", "content", true)].into_iter().enumerate() {
            here(files_content(std::slice::from_ref(&file), true, true));
            let (offers, before) = (rig.desk.offers(), shelf());
            let serving = rig.serve(&cert, vec![holder(5000 + n, name, data.as_bytes())]);
            mac.copy(large(5000 + n));
            serving.join().unwrap();
            settle(&[&mac]);
            assert_eq!((rig.desk.offers() - offers, shelf() - before), (new.into(), new.into()), "{name} {data}");
        }
    }

    #[test]
    fn a_clipboard_that_is_away_for_a_moment() {
        let mac = Fake::start("My Mac", Some(text("one")));
        let rig = rig(&[&mac]);
        rig.air.add(&mac, "Studio", false);
        rig.desk.broken.store(true, Ordering::Release);
        rig.apple.start();
        settle(&[&mac]);
        rig.desk.broken.store(false, Ordering::Release);
        rig.wait_text("one");
    }

    #[test]
    fn nobody_is_asked_while_the_screen_is_locked() {
        let mac = Fake::start("My Mac", Some(text("one")));
        let rig = rig(&[&mac]);
        rig.air.add(&mac, "Studio", false);
        rig.apple.pause(true);
        rig.apple.start();
        thread::sleep(Duration::from_millis(60));
        assert_eq!(mac.count(|f| &f.calls), 0);
        rig.apple.pause(false);
        rig.wait_text("one");
        rig.apple.pause(true);
        wait_for("end of the connection", || mac.count(|f| &f.open) == 0);
        mac.copy(text("two"));
        thread::sleep(Duration::from_millis(60));
        assert_eq!(rig.desk.text(), "one");
        rig.apple.pause(false);
        rig.wait_text("two");
    }

    /// The archive of a clipboard whose contents are somewhere else
    fn large(size: usize) -> Vec<u8> {
        board_archive(&[a_file(0, 20)], &note_for("x"), size)
    }

    fn holder(size: usize, name: &str, data: &[u8]) -> Holder {
        Holder { items: vec![a_file(0, 20)], contents: vec![b'c'; size], size, files: vec![archive(name, data)], no: false }
    }

    #[test]
    fn one_file() {
        let mac = Fake::start("My Mac", Some(large(5000)));
        let rig = rig(&[&mac]);
        let cert = rig.with_certificate();
        let serving = rig.serve(&cert, vec![holder(5000, "a b.txt", b"content")]);
        rig.air.add(&mac, "Studio", false);
        rig.apple.start();
        wait_for("file", || rig.desk.offers() == 1);
        let paths = paths_of(&rig.desk.get(URI_LIST).unwrap().get().unwrap());
        assert_eq!(paths.iter().map(|p| fs::read_to_string(p).unwrap()).collect::<Vec<_>>(), ["content"]);
        assert!(rig.desk.get(GNOME_FILES).unwrap().get().unwrap().starts_with(b"copy\nfile:///"));
        assert_eq!((rig.said.recv().unwrap(), rig.apple.status()), ("a b.txt from My Mac".into(), "From My Mac".into()));
        serving.join().unwrap();
    }

    #[test]
    fn fetching_again() {
        let mac = Fake::start("My Mac", Some(large(5000)));
        let rig = rig(&[&mac]);
        let cert = rig.with_certificate();
        let (good, bad) = (holder(5000, "a.txt", b"content"), Holder { no: true, ..holder(5000, "a.txt", b"") });
        let serving = rig.serve(&cert, vec![bad.clone(), bad.clone(), good]);
        rig.air.add(&mac, "Studio", false);
        rig.apple.start();
        wait_for("file at the third try", || rig.desk.offers() == 1);
        assert_eq!(rig.said.recv().unwrap(), "a.txt from My Mac");
        serving.join().unwrap();
        // Three times is enough
        let serving = rig.serve(&cert, vec![bad.clone(), bad.clone(), bad.clone()]);
        mac.copy(large(6000));
        assert_eq!(rig.said.recv().unwrap(), "What was copied on My Mac could not be fetched");
        serving.join().unwrap();
        settle(&[&mac]);
        assert!(rig.said.try_recv().is_err());
        assert_eq!(fs::read_dir(rig.dir.path().join("shelf")).unwrap().count(), 1, "what did not come leaves nothing behind");
    }

    #[test]
    fn what_is_not_fetched() {
        let mac = Fake::start("My Mac", Some(large(5000)));
        let rig = rig(&[&mac]);
        rig.air.add(&mac, "Studio", false);
        rig.apple.start();
        assert_eq!(rig.said.recv().unwrap(), "My Mac has something to paste that needs the certificate for pictures and files");
        rig.apple.stop();
        rig.with_certificate();
        mac.copy(large(MAX_FETCH as usize + 1));
        rig.apple.start();
        assert_eq!(rig.said.recv().unwrap(), "What was copied on My Mac is too large (200 MB). Send it with AirDrop instead.");
        settle(&[&mac]);
        assert_eq!((rig.said.try_recv().is_err(), rig.desk.offers()), (true, 0));
    }

    #[test]
    fn not_set_up() {
        let (dir, desk) = (TempDir::new(), Arc::new(Desk::default()));
        let id = dir.path().join("id");
        let apple = Apple::with(&id, desk, Arc::default(), &dir.path().join("shelf"), Arc::new(Ear::new(channel().0)), Box::new(Air::default()), FAST);
        assert!(!apple.start());
        assert_eq!(apple.status(), "Not set up");
        apple.hint();
        apple.stop();
        assert_eq!(apple.status(), "Off");
        fs::create_dir(&id).unwrap();
        fs::write(id.join(IDENTITY_FILE), "[]").unwrap();
        assert!(!apple.start());
        assert_eq!(apple.status(), "The identity files cannot be read; import them again");
    }

    fn read(items: &[&[(&str, &[u8])]]) -> Option<Copied> {
        read_copy(&Pasteboard::read(&things(items)).unwrap(), &[])
    }

    fn bytes(copy: &Copied, mime: &str) -> Vec<u8> {
        copy.content[mime].get().unwrap().to_vec()
    }

    #[test]
    fn what_a_copy_looks_like() {
        let got = read(&[&[("public.utf8-plain-text", "hé".as_bytes()), ("public.html", b"<b>h</b>"), ("public.rtf", b"{r}")]]).unwrap();
        assert_eq!((got.text.as_deref(), got.what.as_str()), (Some("hé"), "text"));
        assert_eq!((bytes(&got, HTML), bytes(&got, RTF), bytes(&got, "text/plain;charset=utf-8")), (b"<b>h</b>".to_vec(), b"{r}".to_vec(), "hé".as_bytes().to_vec()));
        for raw in [&b"h\0\xe9\0"[..], b"\xff\xfeh\0\xe9\0", b"\xfe\xff\0h\0\xe9"] {
            assert_eq!(read(&[&[("public.utf16-plain-text", raw)]]).unwrap().text.as_deref(), Some("hé"));
        }
        let two = read(&[&[("public.utf8-plain-text", b"a"), ("public.html", b"a")], &[("public.utf8-plain-text", b"b")]]).unwrap();
        assert_eq!((two.text.as_deref(), two.content.contains_key(HTML)), (Some("a\nb"), false));

        let picture = read(&[&[("public.tiff", b"II"), ("public.png", b"P")]]).unwrap();
        assert_eq!((picture.what.as_str(), picture.content.len(), bytes(&picture, PNG)), ("picture", 1, b"P".to_vec()));
        let picture = read(&[&[("public.tiff", b"II")]]).unwrap();
        assert_eq!(bytes(&picture, "image/tiff"), b"II");
        assert!(picture.content[PNG].get().is_err(), "that was no picture");

        let password = read(&[&[("public.utf8-plain-text", b"pw"), ("org.nspasteboard.ConcealedType", b"x")]]).unwrap();
        assert_eq!((bytes(&password, SECRET_MIME), bytes(&password, TEXT)), (b"secret".to_vec(), b"pw".to_vec()));
        assert!(read(&[&[("com.example.private", b"x")]]).is_none());
        assert!(read(&[&[("public.file-url", b"file:///Users/x/y")]]).is_none());
        assert!(read(&[]).is_none());
    }

    #[test]
    fn taking_over_the_identity() {
        let dir = TempDir::new();
        let (from, id) = (dir.path().join("from"), dir.path().join("id"));
        identity_files(&from.join("sub"), &[]);
        assert_eq!((import(&from, &id).unwrap(), describe(&id)), ("text", "Only text: the certificate for pictures and files is missing"));
        let mode = |name| std::os::unix::fs::PermissionsExt::mode(&fs::metadata(id.join(name)).unwrap().permissions()) & 0o777;
        assert_eq!(mode(IDS_FILE), 0o600);
        let made = rcgen::generate_simple_self_signed(vec!["me".into()]).unwrap();
        fs::write(from.join(KEY_FILES[0]), made.cert.pem()).unwrap();
        fs::write(from.join(KEY_FILES[1]), made.signing_key.serialize_pem()).unwrap();
        assert_eq!((import(&from, &id).unwrap(), describe(&id)), ("text, pictures and files", "text, pictures and files"));

        // A new import is all there is: the old certificate does not stay beside the new identity
        allow(&id, "1", "Phone").unwrap();
        fs::write(id.join("validation_record.cms"), "x").unwrap();
        let text_only = dir.path().join("text only");
        identity_files(&text_only, &[]);
        assert_eq!((import(&text_only, &id).unwrap(), describe(&id)), ("text", "Only text: the certificate for pictures and files is missing"));
        assert_eq!((fs::read_dir(&id).unwrap().count(), allowed(&id).len()), (3, 1), "the user knows the same devices with the same key");
        let other = crate::companion::opack::dict([("edSK", [9; 32][..].into()), ("edPK", [8; 32][..].into())]);
        let other = serde_json::json!([{"data": crate::util::base64(&other.encode())}]).to_string();
        fs::write(text_only.join(IDENTITY_FILE), other).unwrap();
        import(&text_only, &id).unwrap();
        assert_eq!(fs::read_dir(&id).unwrap().count(), 2, "and nothing is left of another account");
        import(&from, &id).unwrap();

        // Bad files change nothing
        let before = fs::read(id.join(IDENTITY_FILE)).unwrap();
        let bad = dir.path().join("bad");
        identity_files(&bad, &[]);
        fs::write(bad.join(IDENTITY_FILE), "[]").unwrap();
        assert_eq!(import(&bad, &id).unwrap_err().to_string(), "the identity in these files cannot be read");
        fs::write(bad.join(IDENTITY_FILE), vec![b' '; MAX_FILE as usize + 1]).unwrap();
        assert!(import(&bad, &id).is_err());
        let why = import(&dir.path().join("nowhere"), &id).unwrap_err().to_string();
        assert!(why.starts_with("rapport_identity.json, rapport_ids.json not found in "), "{why}");
        assert_eq!(fs::read(id.join(IDENTITY_FILE)).unwrap(), before);
        allow(&id, "1", "Phone").unwrap();
        assert_eq!(fs::read_dir(&id).unwrap().count(), 5);
        forget(&id);
        assert_eq!((fs::read_dir(&id).unwrap().count(), describe(&id)), (0, "not set up"));
    }

    #[test]
    fn when_a_certificate_ends() {
        let ends = |not_after| {
            let mut params = rcgen::CertificateParams::new(vec!["me".into()]).unwrap();
            params.not_after = not_after;
            let made = params.self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap();
            expires(made.der())
        };
        assert_eq!(ends(rcgen::date_time_ymd(2000, 2, 29)), Some(951_782_400));
        assert_eq!(ends(rcgen::date_time_ymd(2026, 12, 28)), Some(1_798_416_000));
        assert_eq!(ends(rcgen::date_time_ymd(2060, 1, 1)), Some(2_840_140_800)); // written in another way since 2050
        assert_eq!((expires(b""), expires(b"\x30\x03\x30\x01\x02")), (None, None));
    }
}
