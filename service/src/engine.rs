// SPDX-License-Identifier: GPL-2.0-only
//! The engine behind the service: the one object that has AWDL on this computer.
//!
//! - It turns AWDL on and off, and brings it back when the interface was lost.
//! - It takes files from known devices or from everyone, also for a time only, and holds a request until
//!   somebody has answered it.
//! - It looks for devices nearby and asks them their names.
//! - It sends files to one of them.
//!
//! What happens goes out through one function, `Tell`: the signals of docs/ipc.md. It is called with the
//! engine locked, so signals come in the order in which things happened. It must only pass them on.
//!
//! Three things happen without the lock, for they wait for threads that want it: AWDL coming up or going
//! down (`life` keeps the two apart), a request waiting for its answer, and sending.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver as Answers, RecvTimeoutError, Sender as AnswerTo};
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use indexmap::IndexMap;
use serde_json::{Value, json};

use crate::archive::Bundle;
use crate::ble::{Frame, Handoff, Nearby, Wake};
use crate::bluetooth::{Bluetooth, Want};
use crate::cert::Cert;
use crate::dns::{self, ASQUIC_SERVICE, SHARE_FLAGS, SHARE_SERVICE, Txt};
use crate::http::{self, Client, Host, Https};
use crate::link::{Interface, Link, Mac, Neighbors, Services, SessionWatch, link_local};
use crate::mdns::{self, Mdns, SharePeer};
use crate::mover::Moved;
use crate::names::{MAX_NAME_CHARS, clean_display_name, dns_label, shown, shown_name};
use crate::plist::{self, Plist};
use crate::quic::{self, H3};
use crate::sock::Stop;
use crate::tlv;
use crate::trust::{Trust, TrustStore, TrustedDevice, own_sender_id};
use crate::unheard::{Cure, Unheard};
use crate::upload::{Cancel, PART_PREFIX, Receiver, Started, UploadGrants, peer_key};
use crate::util::{Event, Lock, base64, boot_id, sha256, sha256_hex, since_boot, slept, unix_time, unless_it_panics};
use crate::{Error, Result};

/// A device not heard from for this long leaves the list. One that says goodbye leaves at once; this is for
/// those that walk away, and AWDL is silent for some 20 s at times.
const PEER_TTL: Duration = Duration::from_secs(40);
const MAX_PEERS: usize = 200;
/// Devices asked for their names at the same time
const MAX_RESOLVING: usize = 8;
/// Until a device that answered, but not with a name, is asked again. An iPhone says it only to those it receives from.
const NAMELESS_AGAIN: Duration = Duration::from_secs(15);
/// Requests that may wait for an answer at the same time, in all and from one device. The rest are declined, so
/// that nobody can bury the desktop in questions.
const MAX_OFFERS: usize = 8;
const MAX_OFFERS_PER_PEER: usize = 2;
/// Files of a request that are shown by name, and as many again that are the first of their type
const MAX_SHOWN: usize = 100;
/// Transfers that are over and still in the list
const KEEP_FINISHED: usize = 50;
/// The user hears about so many senders that may not send, in this time: strangers must not fill the screen
const MAX_REFUSALS: usize = 3;
const REFUSALS_IN: Duration = Duration::from_secs(600);
/// A device that has not told us its name after so many tries does not answer
const SILENT_AFTER: u32 = 2;
/// A bookmark has a few hundred bytes. Anything big with that ending is something else.
const MAX_WEBLOC: u64 = 64 << 10;
/// How long stopping waits for files that are on their way to Downloads. The rest gets there the next time.
const SAVE_ON_EXIT: Duration = Duration::from_secs(10);
/// A device that has something to paste says so for two minutes
const COPY_REPEATS: Duration = Duration::from_secs(150);
const REANNOUNCE: Duration = Duration::from_secs(5);
const WAKE_PAUSE: Duration = Duration::from_millis(1500);
/// As many bad looks at the interface in a row, and AWDL starts again
const BAD_LOOKS: u32 = 4;
const ROUND: Duration = Duration::from_millis(500);

/// Takes a signal and its arguments
pub type Tell = Box<dyn Fn(&'static str, Vec<Value>) + Send + Sync>;
/// Moves the files of a transfer to where their owner wants them
pub type Deliver = Arc<dyn Fn(&str, &[PathBuf]) -> Moved + Send + Sync>;
/// How many bytes there is room for where `Deliver` moves them; None if it takes none
pub type Room = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

pub struct Options {
    /// The name others see
    pub name: String,
    pub model: String,
    /// For HTTPS. HTTP/3 takes the same number, so that a firewall needs one rule.
    pub port: u16,
    pub quic: bool,
    /// Another one for HTTP/3
    pub quic_port: u16,
    /// How long a session has nothing in it at first
    pub quiet_start: Duration,
    /// The adapter to use
    pub bluetooth: Option<u16>,
    /// Make permanent neighbour entries
    pub neighbors: bool,
    /// Where files arrive
    pub staging: PathBuf,
    /// Where our certificate is kept; else there is a new one every time
    pub certificate: Option<PathBuf>,
    /// The file with the known devices
    pub known: Option<PathBuf>,
    /// Else the files stay in `staging`
    pub deliver: Option<Deliver>,
    pub room: Option<Room>,
    pub times: Times,
}

/// How patient we are
#[derive(Clone, Debug)]
pub struct Times {
    /// How long a request waits for an answer. A Mac waits as long as we do, an iPhone some two minutes.
    pub ask: Duration,
    /// An iPhone that has just woken up is in the list seconds before it takes connections: for so long it may
    /// refuse them,
    pub refused_for: Duration,
    /// and that often we try
    pub refused_again: Duration,
    /// After a start that failed: until the next one. The last one holds from then on.
    pub retry: Vec<Duration>,
    /// Between two looks at the interface
    pub link_check: Duration,
    /// How long we wait for the files after the connection that the yes was given on has ended
    pub unused: Duration,
}

impl Default for Times {
    fn default() -> Self {
        Times {
            ask: Duration::from_secs(110), refused_for: Duration::from_secs(12), refused_again: Duration::from_millis(1200),
            retry: [10, 30, 60, 120, 300].map(Duration::from_secs).into(), link_check: Duration::from_secs(2),
            unused: Duration::from_secs(30),
        }
    }
}

/// Who may send to us
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Off,
    /// Known devices
    Contacts,
    Everyone,
}

impl Mode {
    pub fn parse(text: &str) -> Result<Mode> {
        match text.trim().to_lowercase().as_str() {
            "off" => Ok(Mode::Off),
            "contacts" => Ok(Mode::Contacts),
            "everyone" => Ok(Mode::Everyone),
            _ => Err(Error::bad(format!("There is no way to receive called {text:?}: it is off, contacts or everyone"))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Contacts => "contacts",
            Mode::Everyone => "everyone",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Status {
    #[default]
    Off,
    Starting,
    On,
    /// There is no interface
    Unavailable,
    Error,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Status::Off => "off",
            Status::Starting => "starting",
            Status::On => "on",
            Status::Unavailable => "unavailable",
            Status::Error => "error",
        }
    }
}

/// How far a transfer is
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// For the answer of the person at the other end
    Waiting,
    Sending,
    Receiving,
    Done,
    Declined,
    Failed,
    Cancelled,
}

impl Stage {
    fn as_str(self) -> &'static str {
        match self {
            Stage::Waiting => "waiting",
            Stage::Sending => "sending",
            Stage::Receiving => "receiving",
            Stage::Done => "done",
            Stage::Declined => "declined",
            Stage::Failed => "failed",
            Stage::Cancelled => "cancelled",
        }
    }
}

/// phone, tablet, laptop, desktop, computer or other, from what a device calls its model and itself
pub fn device_kind(model: &str, name: &str) -> &'static str {
    let text = format!("{model} {name}").to_lowercase();
    let any = |words: &[&str]| words.iter().any(|w| text.contains(w));
    if any(&["iphone"]) {
        "phone"
    } else if any(&["ipad"]) {
        "tablet"
    } else if any(&["macbook"]) {
        "laptop"
    } else if any(&["imac", "macmini", "mac mini", "macstudio", "mac studio", "macpro", "mac pro"]) {
        "desktop"
    } else if any(&["watch", "vision"]) {
        "other"
    } else {
        "computer"
    }
}

/// What we call a device: its instance if that is a plain word, as Apple's always are, else a word made from
/// it. The device chooses the instance, and what we call it ends up on command lines.
pub fn peer_id(instance: &str) -> String {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '-';
    if (1..=63).contains(&instance.len()) && !instance.starts_with('-') && instance.chars().all(word) {
        return instance.into();
    }
    format!("x{}", &sha256_hex(instance.as_bytes())[..16])
}

#[derive(Clone, Debug)]
struct Peer {
    id: String,
    ipv6: Ipv6Addr,
    port: u16,
    host: String,
    name: String,
    model: String,
    takes_files: bool,
    /// It has told us its name
    resolved: bool,
    resolving: bool,
    fails: u32,
    ask_at: Instant,
    /// 0: it has not said that it takes HTTP/3
    quic_port: u16,
    last_seen: Instant,
}

impl Peer {
    /// Is it time to ask for its name?
    fn to_ask(&self, now: Instant) -> bool {
        (!self.resolved || self.name.is_empty()) && !self.resolving && now >= self.ask_at
    }

    fn shown_name(&self) -> String {
        if self.name.is_empty() {
            return shown(self.host.split('.').next().unwrap_or_default(), "Apple device", MAX_NAME_CHARS);
        }
        self.name.clone()
    }

    fn silent(&self) -> bool {
        !self.resolved && self.fails >= SILENT_AFTER
    }

    fn json(&self) -> Value {
        json!({
            "id": self.id, "name": self.shown_name(), "model": self.model, "kind": device_kind(&self.model, &self.name),
            "resolved": self.resolved, "silent": self.silent(), "takes_files": self.takes_files, "quic": self.quic_port != 0,
        })
    }
}

/// A request that waits for an answer
struct Held {
    shown: Value,
    remote: String,
    until: Instant,
    answer: AnswerTo<Answer>,
}

#[derive(Clone, Copy, Default)]
struct Answer {
    accept: bool,
    trust: bool,
}

impl Held {
    fn json(&self) -> Value {
        let mut v = self.shown.clone();
        v["expires_in"] = self.until.saturating_duration_since(Instant::now()).as_secs().into();
        v
    }
}

struct Transfer {
    id: String,
    incoming: bool,
    peer: String,
    /// In the list of devices; empty if it was not in there. Two may have the same name.
    peer_id: String,
    files: Vec<String>,
    /// How many the request said there are: not all of them are in `files`
    asked: usize,
    stage: Stage,
    done: u64,
    total: u64,
    error: String,
    paths: Vec<String>,
    remote: String,
    h3: bool,
    trusted: bool,
    /// Ends the connection it goes over
    stop: Option<Cancel>,
    cancelled: Arc<Event>,
    /// Accepted, and the sender has not begun to send
    accepted: bool,
    /// The user said yes to this very request: a known device is let in without
    by_hand: bool,
    /// The request had a link among its files
    has_link: bool,
}

impl Transfer {
    fn new(id: String, stage: Stage) -> Transfer {
        Transfer {
            id, incoming: true, peer: String::new(), peer_id: String::new(), files: Vec::new(), asked: 0, stage, done: 0, total: 0,
            error: String::new(), paths: Vec::new(), remote: String::new(), h3: false, trusted: false, stop: None,
            cancelled: Arc::default(), accepted: false, by_hand: false, has_link: false,
        }
    }

    fn over(&self) -> bool {
        matches!(self.stage, Stage::Done | Stage::Declined | Stage::Failed | Stage::Cancelled)
    }

    fn add_paths(&mut self, more: &[PathBuf]) {
        self.paths.extend(more.iter().map(|p| p.to_string_lossy().into_owned()));
    }

    fn now(&mut self, stage: Stage, error: impl Into<String>) {
        (self.stage, self.error) = (stage, error.into());
    }

    fn json(&self) -> Value {
        json!({
            "id": self.id, "direction": if self.incoming { "in" } else { "out" }, "peer": self.peer, "peer_id": self.peer_id,
            "files": self.files, "count": self.files.len().max(self.asked), "state": self.stage.as_str(), "done": self.done,
            "total": self.total, "error": self.error, "paths": self.paths, "transport": if self.h3 { "h3" } else { "https" }, "trusted": self.trusted,
        })
    }
}

/// What runs while AWDL is on. It is dropped in this order, and without the lock: that waits for threads
/// that may be about to call us.
struct On {
    interface: Interface,
    /// Our name in mDNS and in AWDL's frames: it stays as it was when AWDL came on
    label: String,
    /// Set when it ends
    stop: Arc<Event>,
    neighbors: Option<Arc<Neighbors>>,
    mdns: Mdns,
    h3: Option<quic::Server>,
    https: http::Server,
}

/// Others see us and may send
struct Window {
    /// By the clock that goes on in a sleep: ten minutes are to be over the next morning
    until: Option<Duration>,
    tlvs: Vec<u8>,
    watch: SessionWatch,
    unheard: Unheard,
}

#[derive(Default)]
struct State {
    name: String,
    /// What the user asked for. The rest is how far we got with it.
    wanted: bool,
    status: Status,
    detail: String,
    on: Option<On>,
    /// Ends the start that is under way
    cancel: Arc<Event>,
    /// Who may send now,
    mode: Mode,
    /// and who may without a time limit. That is kept while AWDL is off.
    lasting: Mode,
    /// When the limit ends, in seconds since 1970; 0: there is none
    until: u64,
    window: Option<Window>,
    /// How many want to see the devices nearby
    browsers: usize,
    peers: HashMap<String, Peer>,
    offers: IndexMap<String, Held>,
    transfers: IndexMap<String, Transfer>,
    /// The transfer each upload belongs to
    uploads: HashMap<String, String>,
    /// Transfers on their way to Downloads
    saving: usize,
    copies: IndexMap<(u16, u8), Instant>,
    woken: Option<Instant>,
    /// The last one that was given out
    ids: u64,
    /// When the user heard about one that may not send, and its address
    refusals: Vec<(Instant, String)>,
}

impl State {
    /// Never one of an earlier run: programs still know those, and would take one transfer for the other.
    fn new_id(&mut self, kind: char) -> String {
        if self.ids == 0 {
            self.ids = (unix_time() * 1000.0) as u64;
        }
        self.ids += 1;
        format!("{kind}{}", self.ids)
    }

    /// Is this one worth a word to the user?
    fn is_news(&mut self, remote: &str) -> bool {
        let now = Instant::now();
        self.refusals.retain(|(at, _)| now.saturating_duration_since(*at) < REFUSALS_IN);
        let again = self.refusals.iter().any(|(at, who)| who == remote && now.saturating_duration_since(*at) < Duration::from_secs(10));
        let news = !again && self.refusals.len() < MAX_REFUSALS;
        if news {
            self.refusals.push((now, remote.into()));
        }
        news
    }

    /// What we call the one at this address: name and ID
    fn sender(&self, remote: &str) -> (String, String) {
        let ip = remote.parse().ok();
        match self.peers.values().find(|p| Some(p.ipv6) == ip) {
            Some(p) => (p.shown_name(), p.id.clone()),
            None => ("Unknown device".into(), String::new()),
        }
    }

    fn sorted_peers(&self) -> Vec<Value> {
        let mut all: Vec<&Peer> = self.peers.values().collect();
        all.sort_by_key(|p| (if p.name.is_empty() { &p.host } else { &p.name }, &p.id));
        all.into_iter().map(Peer::json).collect()
    }
}

pub struct Engine {
    me: Weak<Engine>,
    tell: Tell,
    link: Link,
    options: Options,
    /// Our name for others' lists. It is another one after a restart of the computer, so that nobody can
    /// follow it around.
    instance: String,
    quic_instance: String,
    sender_id: String,
    known: TrustStore,
    /// Requests that were accepted, by the ID of their transfer
    grants: UploadGrants,
    bluetooth: Mutex<Option<Bluetooth>>,
    /// Held while AWDL comes up or goes down; taken before `state`, never after
    life: Mutex<()>,
    /// Each thread that asks a device for its name has one, also when the device has left the list meanwhile
    asking: Arc<()>,
    state: Mutex<State>,
    saved: Condvar,
}

/// The wake frames and the rest of what Bluetooth hears
struct Ears(Weak<Engine>);

impl Engine {
    pub fn new(link: Link, options: Options, tell: Tell) -> Result<Arc<Engine>> {
        let mut new = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut new, 0o700);
        new.recursive(true).create(&options.staging)?;
        for left in std::fs::read_dir(&options.staging)?.flatten() {
            if left.file_name().to_string_lossy().starts_with(PART_PREFIX) {
                let _ = std::fs::remove_dir_all(left.path()); // cut off when we were killed
            }
        }
        let name = clean_display_name(&options.name).unwrap_or_else(|_| "Linux".into());
        let id = |what: &str| format!("aurora-awdl{what}\0{}\0{}", boot_id(), dns_label(&name));
        let (instance, quic_instance) = (sha256_hex(id("").as_bytes())[..12].into(), uuid(id("-quic").as_bytes()));
        let known = TrustStore::new(options.known.clone());
        let (adapter, grants) = (options.bluetooth, UploadGrants::new(options.times.unused));
        let engine = Arc::new_cyclic(|me| Engine {
            me: me.clone(), tell, link, options, instance, quic_instance, sender_id: own_sender_id(), known, grants,
            bluetooth: Mutex::default(), life: Mutex::default(), asking: Arc::default(),
            state: Mutex::new(State { name, ..State::default() }), saved: Condvar::new(),
        });
        if let Some(adapter) = adapter {
            *engine.bluetooth.hold() = Some(Bluetooth::start(adapter, Arc::new(Ears(engine.me.clone())))?);
        }
        Ok(engine)
    }

    fn me(&self) -> Arc<Engine> {
        self.me.upgrade().expect("whoever calls us holds us")
    }

    /// Do this on a thread of its own
    fn spawn(&self, name: &str, job: impl FnOnce(&Engine) + Send + 'static) -> io::Result<()> {
        let me = self.me();
        let new = std::thread::Builder::new().name(name.into()).spawn(move || job(&me));
        new.map(drop).inspect_err(|e| log::error!("No thread for {name}: {e}"))
    }

    // ----------------------------------------------------------------------------------------- what there is

    fn state_json(&self, s: &State) -> Value {
        let receiving = s.window.is_some();
        let remaining = match &s.window {
            None => 0,
            Some(Window { until: None, .. }) => -1,
            Some(Window { until: Some(until), .. }) => until.saturating_sub(since_boot()).as_secs() as i64,
        };
        json!({
            "available": self.link.find().is_some(), "wanted": s.wanted, "enabled": s.on.is_some(),
            "status": s.status.as_str(), "detail": s.detail, "receiving": receiving, "remaining": remaining,
            "discoverable": receiving || s.lasting != Mode::Off,
            "receive_mode": if receiving { s.mode } else { s.lasting }.as_str(), "lasting_mode": s.lasting.as_str(),
            "until": if receiving { s.until } else { 0 }, "trusted_count": self.known.devices().len(), "name": s.name,
            "interface": self.link.name(), "browsing": s.browsers > 0,
            "quic_port": s.on.as_ref().and_then(|on| Some(on.h3.as_ref()?.port())).unwrap_or(0),
        })
    }

    pub fn state(&self) -> Value {
        self.state_json(&self.state.hold())
    }

    pub fn peers(&self) -> Vec<Value> {
        self.state.hold().sorted_peers()
    }

    pub fn offers(&self) -> Vec<Value> {
        self.state.hold().offers.values().map(Held::json).collect()
    }

    pub fn transfers(&self) -> Vec<Value> {
        self.state.hold().transfers.values().map(Transfer::json).collect()
    }

    /// Everything as it is now. Nothing is told between that and the end of `then`, so whoever starts to
    /// listen in there misses nothing.
    pub fn all(&self, then: impl FnOnce(Value)) {
        let s = self.state.hold();
        then(json!({
            "state": self.state_json(&s), "trusted": self.known_devices(), "contacts": self.known.contacts(),
            "peers": s.sorted_peers(), "offers": s.offers.values().map(Held::json).collect::<Vec<_>>(),
            "transfers": s.transfers.values().map(Transfer::json).collect::<Vec<_>>(),
        }));
    }

    /// Files are on their way, in either direction
    pub fn busy(&self) -> bool {
        self.state.hold().transfers.values().any(|t| !t.over())
    }

    fn tell_state(&self, s: &State) {
        (self.tell)("StateChanged", vec![self.state_json(s)]);
    }

    fn tell_peers(&self, s: &State) {
        (self.tell)("PeersChanged", vec![s.sorted_peers().into()]);
    }

    fn tell_transfer(&self, t: &Transfer) {
        (self.tell)("TransferChanged", vec![t.json()]);
    }

    fn tell_closed(&self, offer: &str, outcome: &str) {
        (self.tell)("OfferClosed", vec![offer.into(), outcome.into()]);
    }

    // ----------------------------------------------------------------------------------------- known devices

    pub fn known_devices(&self) -> Vec<Value> {
        self.known.devices().iter().map(TrustedDevice::as_json).collect()
    }

    fn tell_known(&self) {
        let s = self.state.hold();
        (self.tell)("TrustedChanged", vec![self.known_devices().into()]);
        self.tell_state(&s); // it says how many
    }

    pub fn trust(&self, device: &Trust) -> Value {
        let device = self.known.trust(device);
        self.tell_known();
        device.as_json()
    }

    pub fn untrust(&self, id: &str) -> bool {
        let was = self.known.untrust(id);
        if was {
            self.tell_known();
        }
        was
    }

    pub fn contacts(&self) -> Vec<String> {
        self.known.contacts()
    }

    /// Our own addresses and numbers: others see from them who wakes them up.
    pub fn set_contacts<S: AsRef<str>>(&self, contacts: &[S]) -> Vec<String> {
        let contacts = self.known.set_contacts(contacts);
        self.sync_bluetooth(&self.state.hold());
        contacts
    }

    // ----------------------------------------------------------------------------------------- on and off

    /// Turn AWDL on or off. On holds until it is turned off: a start that fails is tried again, and so is one
    /// that has no interface yet, or loses it. That goes on behind this call; off is off when it returns.
    pub fn set_enabled(&self, on: bool) {
        let mut s = self.state.hold();
        s.wanted = on;
        if !on {
            drop(s);
            self.turn_off();
            let mut s = self.state.hold();
            if s.wanted && s.on.is_none() && s.status == Status::Off {
                self.begin(&mut s); // somebody turned it on again while it still ran
            }
        } else if s.on.is_none() && s.status != Status::Starting {
            self.begin(&mut s);
        }
    }

    fn turn_off(&self) {
        let mut s = self.state.hold();
        s.cancel.set(); // a start under way ends at its next step, and cleans up
        let cancel = s.cancel.clone();
        if s.status == Status::Off && s.on.is_none() {
            return;
        }
        (s.status, s.detail) = (Status::Off, String::new());
        drop(s);
        self.stop_running(&cancel, false); // before we return, so that the port is free for the next start
        self.tell_state(&self.state.hold());
    }

    /// Start, or start again. An earlier start gives up.
    fn begin(&self, s: &mut State) {
        s.cancel.set();
        s.cancel = Arc::default();
        self.set_starting(s);
        let cancel = s.cancel.clone();
        if let Err(e) = self.spawn("awdl-start", move |me| me.start(&cancel)) {
            (s.status, s.detail) = (Status::Error, format!("AWDL did not start: {e}"));
        }
        self.tell_state(s);
    }

    fn set_starting(&self, s: &mut State) {
        (s.status, s.detail) = match self.link.find() {
            Some(_) => (Status::Starting, "Starting AWDL…".into()),
            None => (Status::Unavailable, self.link.why_not().0),
        };
    }

    /// Come up, and after a failure try again until it works or nobody wants it any more.
    fn start(&self, cancel: &Arc<Event>) {
        self.stop_running(cancel, true); // it still runs if the interface was lost under it
        let times = &self.options.times;
        let mut retry = times.retry.iter().chain(std::iter::repeat(times.retry.last().unwrap_or(&times.link_check)));
        while !cancel.is_set() {
            let pause = if self.link.find().is_none() {
                times.link_check
            } else if self.start_once(cancel) {
                return;
            } else {
                *retry.next().expect("it never ends")
            };
            if cancel.wait(pause) {
                return;
            }
            let mut s = self.state.hold();
            if cancel.is_set() {
                return;
            }
            let before = s.status;
            self.set_starting(&mut s);
            if s.status != before {
                self.tell_state(&s);
            }
        }
    }

    /// True: it is on, or nobody wants it any more.
    fn start_once(&self, cancel: &Arc<Event>) -> bool {
        let _life = self.life.hold();
        if cancel.is_set() {
            return true; // another start may be running already: leave it alone
        }
        let error = match unless_it_panics(|| self.bring_up(cancel)) {
            Err(e) => e,
            Ok(on) => {
                let mut s = self.state.hold();
                if !cancel.is_set() {
                    self.now_on(&mut s, on);
                    return true;
                }
                drop(s);
                drop(on);
                Error::Cancelled
            }
        };
        self.link.down();
        let mut s = self.state.hold();
        if cancel.is_set() {
            log::info!("AWDL was turned off while it started");
            return true;
        }
        log::warn!("AWDL did not start: {error}");
        (s.status, s.detail) = (Status::Error, format!("AWDL did not start: {error}"));
        self.tell_state(&s);
        false
    }

    /// Start everything. After an error what had started ends again.
    fn bring_up(&self, cancel: &Event) -> Result<On> {
        let go_on = || if cancel.is_set() { Err(Error::Cancelled) } else { Ok(()) };
        self.link.quiet_start(self.options.quiet_start, cancel)?;
        go_on()?;
        let interface = self.link.up(cancel)?;
        go_on()?;
        let name = self.state.hold().name.clone();
        let label = dns_label(&name);
        self.link.set_host(&label);
        let cert = match &self.options.certificate {
            Some(dir) => Cert::load(dir, &name, true)?,
            None => Cert::make(&name)?,
        };
        let me = self.me();
        let at = |port| SocketAddrV6::new(interface.ipv6, port, 0, interface.index);
        let https = http::Server::start(at(self.options.port), &cert, me.clone())?;
        let mut h3 = None;
        if self.options.quic {
            let wanted = if self.options.quic_port != 0 { self.options.quic_port } else { https.port() };
            let start = |port| {
                let new = quic::Server::start(at(port), &cert, me.clone());
                new.inspect_err(|e| log::warn!("No receiver for HTTP/3 on port {port}: {e}")).ok()
            };
            h3 = start(wanted).or_else(|| start(0)); // any other if it is taken
        }
        let mdns = Mdns::start(mdns::Core::new(&interface.name, &[], REANNOUNCE), interface.index, me)?;
        let neighbors = self.options.neighbors.then(|| Arc::new(Neighbors::start(&interface)));
        Ok(On { interface, label, stop: Arc::default(), neighbors, mdns, h3, https })
    }

    fn now_on(&self, s: &mut State, on: On) {
        let h3 = on.h3.as_ref().map_or(String::new(), |h3| format!(" (HTTP/3: {})", h3.port()));
        log::info!("AWDL on: [{}%{}]:{}{h3} as {}", on.interface.ipv6, on.interface.name, on.https.port(), s.name);
        let stop = on.stop.clone();
        s.on = Some(on);
        (s.status, s.detail) = (Status::On, String::new());
        (s.mode, s.until) = (s.lasting, 0); // a time limit ended with the last run
        if s.mode != Mode::Off {
            self.open_window(s, None);
        }
        self.sync_bluetooth(s);
        let _ = self.spawn("awdl-loop", move |me| {
            let mut rounds = Rounds::default();
            while !stop.wait(ROUND) {
                // One bad turn must not leave AWDL without its loop: a time limit would never end
                if catch_unwind(AssertUnwindSafe(|| me.round(&mut rounds, &stop))).is_err() {
                    log::error!("A turn of the loop failed. The next one comes all the same");
                }
            }
        });
        self.tell_state(s);
    }

    /// Take everything down that runs, to start `again` or not. `cancel` is that of the caller: there may be a newer
    /// start by the time it is our turn. That one takes down what was there before it, and is not ours to end.
    fn stop_running(&self, cancel: &Arc<Event>, again: bool) {
        let _life = self.life.hold();
        let on = {
            let mut s = self.state.hold();
            if !Arc::ptr_eq(&s.cancel, cancel) || (again && cancel.is_set()) {
                return;
            }
            self.close_window(&mut s);
            let Some(on) = s.on.take() else { return };
            on.stop.set();
            for (id, _) in s.offers.drain(..) {
                self.tell_closed(&id, "gone"); // whoever waits for the answer sees that there will be none
            }
            for t in s.transfers.values_mut() {
                self.cancel_transfer(t);
            }
            s.peers.clear();
            self.grants.clear();
            self.sync_bluetooth(&s);
            self.tell_peers(&s);
            if again {
                self.tell_state(&s); // it is not on until it has started again
            }
            on
        };
        drop(on);
        self.link.set_services(&[]);
        self.link.down();
    }

    /// The program ends. What the user wanted stays as it was, for the next time.
    pub fn shutdown(&self) {
        self.turn_off();
        drop(self.life.hold()); // a start that was cancelled still has to give the interface back
        let bluetooth = self.bluetooth.hold().take();
        drop(bluetooth);
        let s = self.state.hold();
        let _ = self.saved.wait_timeout_while(s, SAVE_ON_EXIT, |s| s.saving > 0).unwrap_or_else(PoisonError::into_inner);
    }

    /// Our name for others; returns it as they will see it. In AWDL's frames it follows when AWDL comes on again.
    pub fn set_name(&self, name: &str) -> Result<String> {
        let name = clean_display_name(name)?;
        log::info!("Name: {name}");
        let mut s = self.state.hold();
        s.name = name.clone();
        self.tell_state(&s);
        Ok(name)
    }

    // ----------------------------------------------------------------------------------------- who may send

    /// With `seconds` only for that long, as "Everyone for 10 Minutes" on an iPhone, and then what was set before
    /// holds again. Where that was everyone too it is known devices: the time would end in nothing. Without, it
    /// stays, also while AWDL is off.
    pub fn set_receive_mode(&self, mode: &str, seconds: u32) -> Result<()> {
        let mode = Mode::parse(mode)?;
        let limit = (seconds > 0 && mode != Mode::Off).then(|| Duration::from_secs(seconds.into()));
        let mut s = self.state.hold();
        if limit.is_none() {
            s.lasting = mode;
        } else if s.on.is_none() {
            return Err(Error::bad("AWDL is off"));
        } else if mode == Mode::Everyone && s.lasting == Mode::Everyone {
            s.lasting = Mode::Contacts;
        }
        s.mode = mode;
        s.until = limit.map_or(0, |limit| unix_time() as u64 + limit.as_secs());
        let until = limit.map(|limit| since_boot() + limit);
        if mode == Mode::Off {
            self.close_window(&mut s);
        } else if let Some(window) = &mut s.window {
            window.until = until;
            self.announce_waking(&mut s);
        } else {
            self.open_window(&mut s, until);
        }
        self.tell_state(&s);
        Ok(())
    }

    /// The same without a word about who: as it is, or everyone. Negative: nobody.
    pub fn set_receiving(&self, seconds: i32) -> Result<()> {
        let Ok(seconds) = u32::try_from(seconds) else { return self.set_receive_mode("off", 0) };
        let mode = self.state.hold().mode;
        self.set_receive_mode(if mode == Mode::Off { Mode::Everyone } else { mode }.as_str(), seconds)
    }

    /// After a time limit what holds without one is back.
    fn end_limit(&self, s: &mut State) {
        let Some(window) = &mut s.window else { return };
        if window.until.is_none_or(|until| since_boot() < until) {
            return;
        }
        window.until = None;
        (s.mode, s.until) = (s.lasting, 0);
        log::info!("Receiving: the time is up, now {}", s.mode.as_str());
        if s.mode == Mode::Off {
            self.close_window(s);
        }
        self.tell_state(s);
    }

    /// Nothing happens while AWDL is off.
    fn open_window(&self, s: &mut State, until: Option<Duration>) {
        let Some(on) = &s.on else { return };
        let port = on.https.port();
        // Without a word about HTTP/3, for which there is little room. It is in the mDNS packets.
        let tlvs = tlv::share_services(&self.instance, &on.label, port, SHARE_FLAGS, None).unwrap_or_else(|e| {
            log::warn!("Nothing about us in AWDL's own frames: {e}");
            Vec::new()
        });
        if !tlvs.is_empty() {
            self.link.set_services(&tlvs);
        }
        let service = dns::Service {
            service_type: SHARE_SERVICE.into(), instance: self.instance.clone(), host: format!("{}.local.", on.label),
            ipv6: on.interface.ipv6, ipv4: None, port, txt: Txt::from([("flags".into(), SHARE_FLAGS.to_string())]),
            quic: on.h3.as_ref().map(|h3| (self.quic_instance.clone(), h3.port())),
        };
        match on.mdns.publish(service) {
            Ok(()) => on.mdns.burst(3, Duration::from_millis(200)),
            Err(e) => log::warn!("Nothing about us in mDNS: {e}"),
        }
        let watch = SessionWatch::new(self.options.quiet_start, self.link.sessions(), slept());
        s.window = Some(Window { until, tlvs, watch, unheard: Unheard::default() });
        self.sync_bluetooth(s);
        log::info!("Receiving: visible as {}", s.name);
    }

    fn close_window(&self, s: &mut State) {
        let Some(window) = s.window.take() else { return };
        if let Some(on) = &s.on {
            on.mdns.withdraw(SHARE_SERVICE); // others drop us from their lists now
        }
        if !window.tlvs.is_empty() {
            self.link.set_services(&[]);
        }
        self.sync_bluetooth(s);
        log::info!("Receiving: closed");
    }

    /// Somebody nearby is waking up: announce ourselves now and a few times in the next seconds, for its radio
    /// takes a while to find ours.
    fn announce_waking(&self, s: &mut State) {
        let (Some(on), Some(_)) = (&s.on, &s.window) else { return };
        if s.woken.is_some_and(|t| t.elapsed() < WAKE_PAUSE) {
            return;
        }
        s.woken = Some(Instant::now());
        let stop = on.stop.clone();
        let _ = self.spawn("awdl-wake", move |me| {
            for pause in [0, 400, 700, 1100, 1600] {
                if stop.wait(Duration::from_millis(pause)) {
                    return;
                }
                let s = me.state.hold();
                match (&s.on, &s.window) {
                    (Some(on), Some(_)) if !stop.is_set() => on.mdns.announce(),
                    _ => return,
                }
            }
        });
    }

    fn sync_bluetooth(&self, s: &State) {
        if let Some(bluetooth) = &*self.bluetooth.hold() {
            let contacts = self.known.contacts();
            let contacts: Vec<&str> = contacts.iter().map(String::as_str).collect();
            let wake = s.on.is_some() && s.browsers > 0;
            bluetooth.want(Want { listen: s.window.is_some(), advertise: wake.then(|| Wake::new(&contacts).advertisement()) });
        }
    }

    /// Something to paste is new only the first time it is said.
    fn heard_copy(&self, copy: &Handoff) {
        let (now, key) = (Instant::now(), (copy.sequence, copy.tag));
        let mut s = self.state.hold();
        let before = s.copies.shift_remove(&key);
        s.copies.insert(key, now);
        if s.copies.len() > 64 {
            s.copies.shift_remove_index(0);
        }
        if before.is_none_or(|t| now.duration_since(t) > COPY_REPEATS) {
            (self.tell)("CopyNearby", Vec::new());
        }
    }

    // ----------------------------------------------------------------------------------------- requests

    /// Answer a request. False if it is not there any more.
    pub fn answer(&self, offer: &str, accept: bool, trust: bool) -> bool {
        let mut s = self.state.hold();
        let Some(held) = s.offers.shift_remove(offer) else { return false };
        self.tell_closed(offer, if accept { "accepted" } else { "declined" });
        let _ = held.answer.send(Answer { accept, trust: accept && trust });
        true
    }

    fn wait_for_answer(&self, id: &str, answers: &Answers<Answer>, gone: &mut dyn FnMut() -> bool) -> Answer {
        let until = Instant::now() + self.options.times.ask;
        let outcome = loop {
            match answers.recv_timeout(until.saturating_duration_since(Instant::now()).min(ROUND)) {
                Ok(answer) => return answer,
                Err(RecvTimeoutError::Disconnected) => return Answer::default(), // turned off
                Err(RecvTimeoutError::Timeout) if gone() => break "gone",
                Err(RecvTimeoutError::Timeout) if Instant::now() >= until => break "expired",
                Err(RecvTimeoutError::Timeout) => {}
            }
        };
        if self.state.hold().offers.shift_remove(id).is_some() {
            self.tell_closed(id, outcome);
        }
        answers.try_recv().unwrap_or_default() // it may have come at the last moment
    }

    fn add_transfer(&self, s: &mut State, t: Transfer) {
        let mut surplus = (s.transfers.values().filter(|t| t.over()).count() + 1).saturating_sub(KEEP_FINISHED);
        s.transfers.retain(|_, t| {
            let drop = surplus > 0 && t.over();
            surplus -= usize::from(drop);
            !drop
        });
        self.tell_transfer(&t);
        s.transfers.insert(t.id.clone(), t);
    }

    /// Files that nobody was asked about, or no longer in our list; returns the ID of a new transfer for them.
    fn add_unknown(&self, s: &mut State, remote: &str) -> String {
        let mut t = Transfer::new(s.new_id('t'), Stage::Receiving);
        t.remote = peer_key(remote);
        (t.peer, t.peer_id) = s.sender(&t.remote);
        let id = t.id.clone();
        self.add_transfer(s, t);
        id
    }

    /// Links and text for the desktop. A link opens by itself only if the user said yes to it, and to no more than
    /// that one: no web page is to appear because somebody nearby wants it to. Among files it is not `alone`.
    fn tell_handoffs(&self, t: &Transfer, items: &[(&'static str, String)], alone: bool) {
        for (kind, value) in items {
            let open = *kind == "url" && t.by_hand && alone && items.len() == 1;
            (self.tell)("HandoffReceived", vec![json!({"sender": t.peer, "kind": kind, "value": value, "auto_open": open})]);
        }
    }

    /// Files that are here and were not saved: `job` does it now. They came with the transfer `of`, which stays as it is
    /// if nothing comes of it; without one a run before this one received them, and they get a transfer of their own.
    pub fn recover(&self, of: Option<&str>, files: Vec<String>, job: impl FnOnce() -> Moved + Send + 'static) -> String {
        let mut s = self.state.hold();
        let id = of.map_or_else(|| {
            let mut t = Transfer::new(s.new_id('t'), Stage::Receiving);
            (t.peer, t.files) = ("an earlier transfer".into(), files);
            let id = t.id.clone();
            self.add_transfer(&mut s, t);
            id
        }, String::from);
        self.save(&mut s, &id, job);
        id
    }

    /// On a thread of its own, so that other uploads go on meanwhile.
    fn save(&self, s: &mut State, id: &str, job: impl FnOnce() -> Moved + Send + 'static) {
        s.saving += 1;
        let transfer = id.to_string();
        let run = move |me: &Engine| {
            let result = unless_it_panics(|| Ok(job())).unwrap_or_else(Moved::failed);
            let mut s = me.state.hold();
            me.now_saved(&mut s, &transfer, result);
        };
        if let Err(e) = self.spawn("awdl-deliver", run) {
            self.now_saved(s, id, Moved::failed(e));
        }
    }

    fn now_saved(&self, s: &mut State, id: &str, moved: Moved) {
        s.saving -= 1;
        self.saved.notify_all();
        let Some(t) = s.transfers.get_mut(id) else { return };
        let Some(e) = moved.error else { return self.arrived(t, &moved.files) };
        t.add_paths(&moved.files);
        let why = match t.paths.len() {
            0 => format!("could not save the files: {e}"),
            n => format!("could not save all the files, only {n} of them: {e}"),
        };
        // Tried again, and still nothing: that is no news, though the words may be others (how much room there is)
        let news = t.stage != Stage::Failed || !moved.files.is_empty();
        if news {
            log::warn!("Saving the files of {id}: {why}");
        }
        t.now(Stage::Failed, why);
        if news {
            self.tell_transfer(t);
        }
    }

    fn arrived(&self, t: &mut Transfer, paths: &[PathBuf]) {
        t.add_paths(paths);
        t.done = t.done.max(t.total);
        t.now(Stage::Done, "");
        self.tell_transfer(t);
    }

    // ----------------------------------------------------------------------------------------- devices nearby

    /// Look for devices. Every true needs a false.
    pub fn browse(&self, on: bool) {
        let mut s = self.state.hold();
        s.browsers = if on { s.browsers + 1 } else { s.browsers.saturating_sub(1) };
        self.sync_bluetooth(&s);
        self.tell_state(&s);
    }

    /// Make sure that we can answer this device.
    fn know(&self, ip: Ipv6Addr) {
        let neighbors = self.state.hold().on.as_ref().and_then(|on| on.neighbors.clone());
        if let Some(neighbors) = neighbors {
            neighbors.know(ip);
        }
    }

    /// Ask a new device its name and model.
    fn resolve(&self, id: &str) {
        let (to, sender) = {
            let s = self.state.hold();
            let (Some(peer), Some(on)) = (s.peers.get(id), &s.on) else { return };
            (SocketAddrV6::new(peer.ipv6, peer.port, 0, on.interface.index), self.as_sender(&s))
        };
        let reply = unless_it_panics(|| Client { link: Https::new(to, Duration::from_secs(5)), sender }.discover());
        let mut s = self.state.hold();
        let Some(peer) = s.peers.get_mut(id) else { return };
        peer.resolving = false;
        match reply {
            Ok(info) => {
                let word = |key: &str, old: &str| shown(info.get(key).and_then(Plist::text).unwrap_or_default(), old, MAX_NAME_CHARS);
                peer.name = word("ReceiverComputerName", &peer.name);
                peer.model = word("ReceiverModelName", &peer.model);
                peer.takes_files = info.get("IsAirDropable") != Some(&Plist::Bool(false));
                (peer.resolved, peer.fails) = (true, 0);
                peer.ask_at = Instant::now() + NAMELESS_AGAIN;
                self.tell_peers(&s);
            }
            Err(e) => {
                log::debug!("/Discover to {id}: {e}");
                peer.ask_at = Instant::now() + Duration::from_secs((2 << peer.fails.min(3)).min(15));
                let was = peer.silent();
                peer.fails += 1;
                if peer.silent() != was {
                    self.tell_peers(&s);
                }
            }
        }
    }

    fn as_sender(&self, s: &State) -> http::Sender {
        http::Sender { name: s.name.clone(), model: self.options.model.clone(), id: self.sender_id.clone() }
    }

    // ----------------------------------------------------------------------------------------- sending

    /// Send files and folders to a device in the list; returns the ID of the transfer at once.
    pub fn send(&self, to: &str, files: Bundle) -> Result<String> {
        if files.is_empty() {
            return Err(Error::bad("There is nothing to send"));
        }
        let mut s = self.state.hold();
        if s.on.is_none() {
            return Err(Error::bad("AWDL is off"));
        }
        let peer = s.peers.get(to).cloned().ok_or_else(|| Error::bad("That device is no longer nearby"))?;
        let mut t = Transfer::new(s.new_id('t'), Stage::Waiting);
        (t.incoming, t.peer, t.peer_id) = (false, peer.shown_name(), peer.id.clone());
        (t.files, t.total) = (files.names(), files.total());
        let sending = Sending { id: t.id.clone(), files, cancelled: t.cancelled.clone(), asked: false };
        let id = t.id.clone();
        self.add_transfer(&mut s, t);
        drop(s);
        self.browse(true); // keep the devices awake, and our list fresh, until it is over
        let started = self.spawn(&format!("awdl-send-{id}"), move |me| {
            sending.run(me, peer);
            me.browse(false);
        });
        if let Err(e) = started {
            self.browse(false);
            self.change(&id, |t| t.now(Stage::Failed, e.to_string()));
        }
        Ok(id)
    }

    /// Change a transfer, and say so
    fn change(&self, id: &str, how: impl FnOnce(&mut Transfer)) {
        if let Some(t) = self.state.hold().transfers.get_mut(id) {
            how(t);
            self.tell_transfer(t);
        }
    }

    /// Send a link as a bookmark, which opens at the other end.
    pub fn send_url(&self, to: &str, url: &str, title: &str) -> Result<String> {
        self.send_made(to, title, "Link", ".webloc", plist::webloc(url)?)
    }

    /// Send text; if it is a link, as one.
    pub fn send_text(&self, to: &str, text: &str, title: &str) -> Result<String> {
        let link = text.trim();
        if (link.starts_with("http://") || link.starts_with("https://")) && !link.contains([' ', '\n']) {
            return self.send_url(to, link, title);
        }
        self.send_made(to, title, "Clipboard", ".txt", text.into())
    }

    /// Send a file made here. Of the title only letters, digits and a few harmless signs go into its name.
    fn send_made(&self, to: &str, title: &str, other: &str, ending: &str, data: Vec<u8>) -> Result<String> {
        let safe: String = title.chars().map(|c| if c.is_alphanumeric() || " -_.".contains(c) { c } else { '_' }).collect();
        let safe: String = safe.trim_matches([' ', '.']).chars().take(48).collect();
        self.send(to, Bundle::made(&format!("{}{ending}", if safe.is_empty() { other } else { &safe }), data))
    }

    /// False if it is over already.
    pub fn cancel(&self, id: &str) -> bool {
        self.state.hold().transfers.get_mut(id).is_some_and(|t| self.cancel_transfer(t))
    }

    fn cancel_transfer(&self, t: &mut Transfer) -> bool {
        if t.over() || (t.incoming && t.stop.is_none() && !t.accepted) {
            return false; // or all here, and on its way to Downloads
        }
        t.cancelled.set();
        if let Some(stop) = &t.stop {
            stop();
        } else if t.accepted {
            // Nothing was sent yet: take the yes back
            self.grants.revoke(&t.remote, &t.id);
            t.now(Stage::Cancelled, "");
            self.tell_transfer(t);
        }
        true
    }

    /// Those that are over leave the list.
    pub fn clear_finished(&self) {
        let mut s = self.state.hold();
        s.transfers.retain(|_, t| !t.over());
        (self.tell)("TransfersCleared", Vec::new());
    }

    // ----------------------------------------------------------------------------------------- again and again

    /// Twice a second while AWDL is on
    fn round(&self, r: &mut Rounds, stop: &Event) {
        let now = Instant::now();
        let mut s = self.state.hold();
        if stop.is_set() {
            return;
        }
        self.end_limit(&mut s);
        let before = s.peers.len();
        s.peers.retain(|_, p| now.saturating_duration_since(p.last_seen) <= PEER_TTL);
        if s.peers.len() != before {
            self.tell_peers(&s);
        }
        for id in self.grants.sweep() {
            if let Some(t) = s.transfers.get_mut(&id).filter(|t| t.stage == Stage::Receiving && t.accepted) {
                t.now(Stage::Failed, "The sender never sent the files");
                self.tell_transfer(t);
            }
        }
        let room = (MAX_RESOLVING + 1).saturating_sub(Arc::strong_count(&self.asking));
        let mut waiting: Vec<&mut Peer> = s.peers.values_mut().filter(|p| p.to_ask(now)).collect();
        waiting.sort_by_key(|p| (p.resolved, p.fails, p.ask_at)); // those that never answer are not in the way of a new one
        for p in waiting.into_iter().take(room) {
            let (id, one) = (p.id.clone(), self.asking.clone());
            let ask = move |me: &Engine| {
                me.resolve(&id);
                drop(one);
            };
            p.resolving = self.spawn("awdl-discover", ask).is_ok();
        }
        let browsing = s.browsers > 0;
        let sending = |t: &Transfer| matches!(t.stage, Stage::Sending | Stage::Receiving) && !t.accepted;
        // The driver reads out what it heard under the same lock it moves our frames with: not often while it has to
        let pause = Duration::from_secs(if s.transfers.values().any(sending) { 3 } else { 1 });
        drop(s);

        if r.checked.is_none_or(|t| now.duration_since(t) >= self.options.times.link_check) {
            r.checked = Some(now);
            self.watch_link(r, stop);
        }
        if r.looked.is_none_or(|t| now.duration_since(t) >= pause) {
            r.looked = Some(now);
            self.look_at_driver(r, stop);
        }
        if browsing && r.asked.is_none_or(|t| now.duration_since(t) >= pause) {
            r.asked = Some(now);
            self.look_for_peers();
        }
    }

    /// Our sockets do not notice when the interface goes: look, and start again on a fresh one.
    fn watch_link(&self, r: &mut Rounds, stop: &Event) {
        let is = self.link.state();
        let mut s = self.state.hold();
        let Some(on) = s.on.as_ref().filter(|_| !stop.is_set()) else { return };
        let why = match is {
            _ if is.index == 0 => "it is gone",
            _ if is.index != on.interface.index => "it was replaced by a new one",
            _ if !is.up => "something turned it off",
            _ if !is.carrier => "the driver did not bring it back",
            _ => {
                r.bad = 0;
                return;
            }
        };
        r.bad += 1;
        if r.bad >= BAD_LOOKS && s.status == Status::On { // not if it starts already, or is being turned off
            log::warn!("{} stopped working ({why}): starting AWDL again", self.link.name());
            r.bad = 0;
            self.begin(&mut s);
        }
    }

    /// Has it begun a new session, and are there new devices?
    fn look_at_driver(&self, r: &mut Rounds, stop: &Event) {
        let sessions = self.link.sessions();
        let mut guard = self.state.hold();
        let s = &mut *guard;
        let Some(on) = s.on.as_ref().filter(|_| !stop.is_set()) else { return };
        self.link.settle();
        if let Some(window) = &mut s.window {
            match window.watch.look(sessions, slept(), Instant::now()) {
                Some(Services::TakeOut) => {
                    self.link.set_services(&[]);
                }
                Some(Services::PutBack) => {
                    if !window.tlvs.is_empty() {
                        self.link.set_services(&window.tlvs);
                    }
                    r.seen.clear();
                    on.neighbors.iter().for_each(|n| n.again());
                    on.mdns.burst(3, Duration::from_millis(200));
                }
                None => {}
            }
        }
        let Some(neighbors) = on.neighbors.clone() else { return };
        drop(guard);
        let new: Vec<Mac> = self.link.peers().into_iter().filter(|mac| r.seen.insert(*mac)).collect();
        new.iter().for_each(|mac| neighbors.know(link_local(*mac)));
        if !new.is_empty() {
            self.announce_waking(&mut self.state.hold());
        }
    }

    /// A device asks who takes files, and knows some. If we are not among them time after time, it does not hear us.
    fn asked_at(&self, ip: Ipv6Addr, knows_us: bool, now: Instant) {
        if knows_us {
            return self.heard_us(ip, "names us", now);
        }
        let mut s = self.state.hold();
        if s.on.as_ref().is_none_or(|on| on.interface.ipv6 == ip) {
            return; // another program here
        }
        // Without our services in the frames there is nothing to cure
        let Some(window) = s.window.as_mut().filter(|w| !w.watch.is_out()) else { return };
        let Some(cure) = window.unheard.missed(ip, now) else { return };
        if window.watch.cure(cure == Cure::Long, now) == Some(Services::TakeOut) {
            let time = match cure {
                Cure::Short => "a while",
                Cure::Long => "longer, until there is a new session: the short time did not help",
            };
            log::info!("{ip} asks who takes files and knows others, but not us: our services leave AWDL's frames for {time}");
            self.link.set_services(&[]);
        }
    }

    fn heard_us(&self, ip: Ipv6Addr, how: &str, now: Instant) {
        let mut s = self.state.hold();
        if let Some(ago) = s.window.as_mut().and_then(|w| w.unheard.heard(ip, now)) {
            log::info!("{ip} {how} now, {} s after our services left AWDL's frames for its sake", ago.as_secs());
        }
    }

    fn look_for_peers(&self) {
        self.ask_for_peers();
        for peer in tlv::peers(&self.link.services(), self.link.name(), Instant::now()) {
            mdns::Listener::peer(self, &peer);
        }
        // What a device says about HTTP/3 may come after the rest
        let mut guard = self.state.hold();
        let s = &mut *guard;
        let Some(on) = &s.on else { return };
        let mut news = false;
        for p in s.peers.values_mut().filter(|p| p.quic_port == 0) {
            p.quic_port = self.quic_port_of(on, &p.host);
            news |= p.quic_port != 0;
        }
        if news {
            self.tell_peers(s);
        }
    }

    fn ask_for_peers(&self) {
        if let Some(on) = &self.state.hold().on {
            on.mdns.ask(SHARE_SERVICE);
            if self.options.quic {
                on.mdns.ask(ASQUIC_SERVICE);
            }
        }
    }

    /// 0 if it has not said that it takes HTTP/3, or we do not
    fn quic_port_of(&self, on: &On, host: &str) -> u16 {
        if !self.options.quic {
            return 0;
        }
        on.mdns.quic_of(host).first().map_or(0, |(_, port)| *port)
    }
}

/// What the loop knows from the rounds before
#[derive(Default)]
struct Rounds {
    checked: Option<Instant>,
    looked: Option<Instant>,
    asked: Option<Instant>,
    /// Looks at the interface that were bad, in a row
    bad: u32,
    /// The devices the driver has told us about
    seen: HashSet<Mac>,
}

impl Nearby for Ears {
    fn wake(&self, _: &Wake) {
        if let Some(engine) = self.0.upgrade() {
            engine.announce_waking(&mut engine.state.hold());
        }
    }

    fn frame(&self, frame: &Frame) {
        let copy = Handoff::from(frame).filter(|h| h.clipboard_ready);
        if let (Some(copy), Some(engine)) = (copy, self.0.upgrade()) {
            engine.heard_copy(&copy);
        }
    }
}

impl mdns::Listener for Engine {
    fn source(&self, ip: Ipv6Addr) {
        self.know(ip);
    }

    fn asked(&self, ip: Ipv6Addr, knows_us: bool) {
        self.asked_at(ip, knows_us, Instant::now());
    }

    fn peer(&self, new: &SharePeer) {
        if new.instance_id == self.instance {
            return;
        }
        self.know(new.ipv6);
        let id = peer_id(&new.instance_id);
        let mut guard = self.state.hold();
        let s = &mut *guard;
        let Some(on) = &s.on else { return };
        let (now, quic_port) = (Instant::now(), self.quic_port_of(on, &new.host_name));
        if let Some(p) = s.peers.get_mut(&id) {
            let quic_port = if quic_port == 0 { p.quic_port } else { quic_port };
            let news = (p.quic_port, &p.host) != (quic_port, &new.host_name);
            let was = p.silent();
            if (p.ipv6, p.port) != (new.ipv6, new.port) {
                (p.ask_at, p.fails) = (now, 0); // it moved: worth asking again
            }
            (p.ipv6, p.port, p.quic_port, p.last_seen) = (new.ipv6, new.port, quic_port, now);
            if news || was != p.silent() {
                p.host = new.host_name.clone();
                self.tell_peers(s);
            }
        } else {
            if s.peers.len() >= MAX_PEERS {
                // Make room: the one that failed most, of these the one not heard from for longest
                let worst = s.peers.values().filter(|p| !p.resolved).max_by_key(|p| (p.fails, Reverse(p.last_seen)));
                let Some(worst) = worst.map(|p| p.id.clone()) else {
                    log::debug!("{MAX_PEERS} devices are in the list already: no room for {id}");
                    return;
                };
                log::debug!("The list of devices is full: {id} takes the place of {worst}");
                s.peers.remove(&worst);
            }
            s.peers.insert(id.clone(), Peer {
                id, ipv6: new.ipv6, port: new.port, host: new.host_name.clone(), name: String::new(), model: String::new(),
                takes_files: true, resolved: false, resolving: false, fails: 0, ask_at: now, quic_port, last_seen: now,
            });
            self.tell_peers(s);
        }
    }

    fn peer_gone(&self, instance: &str) {
        let mut s = self.state.hold();
        if s.peers.remove(&peer_id(instance)).is_some() {
            self.tell_peers(&s);
        }
    }
}

impl Receiver for Engine {
    fn dir(&self) -> PathBuf {
        self.options.staging.clone()
    }

    fn grants(&self) -> &UploadGrants {
        &self.grants
    }

    fn room(&self) -> Option<u64> {
        self.options.room.as_ref()?()
    }

    fn started(&self, up: Started) {
        let mut s = self.state.hold();
        // Failed: it broke off, and the sender tries again on the same yes
        let known = |t: &Transfer| !t.cancelled.is_set() && matches!(t.stage, Stage::Receiving | Stage::Failed);
        let id = if s.transfers.get(up.ask).is_some_and(known) { up.ask.into() } else { self.add_unknown(&mut s, up.remote) };
        s.uploads.insert(up.id.into(), id.clone());
        let t = &mut s.transfers[&id];
        t.now(Stage::Receiving, "");
        (t.done, t.accepted, t.h3, t.stop) = (0, false, up.id.starts_with("h3-"), Some(up.cancel.clone()));
        t.total = t.total.max(up.total);
        self.tell_transfer(t);
    }

    fn progress(&self, upload: &str, _: &str, done: u64, total: u64) {
        let mut guard = self.state.hold();
        let s = &mut *guard;
        let Some(t) = s.uploads.get(upload).and_then(|id| s.transfers.get_mut(id)) else { return };
        if t.stage == Stage::Receiving {
            (t.done, t.total) = (done, t.total.max(total));
            self.tell_transfer(t);
        }
    }

    fn received(&self, upload: &str, files: &[PathBuf], remote: &str) -> bool {
        // What came, which need not be what the request said
        let dir = &self.options.staging;
        let mut names: Vec<String> = files.iter().filter_map(|p| Some(p.strip_prefix(dir).ok()?.iter().next()?.to_string_lossy().into_owned())).collect();
        names.sort();
        names.dedup();
        let mut s = self.state.hold();
        let id = match s.uploads.get(upload).filter(|id| s.transfers.contains_key(*id)) {
            Some(id) => id.clone(),
            None => self.add_unknown(&mut s, remote),
        };
        let t = &mut s.transfers[&id];
        t.stop = None; // from here on it cannot be cancelled
        if !names.is_empty() {
            (t.files, t.asked) = (names, 0);
        }
        if t.has_link {
            self.tell_handoffs(t, &links_in(files), t.files.len() == 1);
        }
        match &self.options.deliver {
            Some(deliver) => {
                let (deliver, transfer, files) = (deliver.clone(), id.clone(), files.to_vec());
                self.save(&mut s, &id, move || deliver(&transfer, &files));
            }
            None => self.arrived(t, files),
        }
        true
    }

    fn ended(&self, upload: &str, _: &str, ok: bool, error: &str) {
        let mut guard = self.state.hold();
        let s = &mut *guard;
        let Some(t) = s.uploads.remove(upload).and_then(|id| s.transfers.get_mut(&id)) else { return };
        t.stop = None;
        if ok || t.over() {
            return;
        }
        if t.cancelled.is_set() || error == "cancelled" {
            t.now(Stage::Cancelled, "");
        } else {
            t.now(Stage::Failed, if error.is_empty() { "upload failed" } else { error });
        }
        self.tell_transfer(t);
    }
}

impl Host for Engine {
    fn names(&self) -> (String, String) {
        (self.state.hold().name.clone(), self.options.model.clone())
    }

    fn peer(&self, remote: &str) {
        if let Ok(ip) = peer_key(remote).parse() {
            self.know(ip);
            self.heard_us(ip, "has connected", Instant::now());
        }
    }

    fn ask(&self, offer: &mut http::Offer, gone: &mut dyn FnMut() -> bool) -> bool {
        let device = self.known.find(&offer.sender_id, "", "");
        let known = device.is_some();
        let auto = device.is_some_and(|d| d.auto_accept);
        // By its name alone, or with an ID that is new to us, a device may ask but is not let in
        let may_ask = known || self.known.is_named(&offer.sender);
        let remote = peer_key(&offer.remote);
        let mut shown = shown_offer(offer, known); // before the lock: there may be very many files
        shown["new_id"] = json!(may_ask && !known); // worth a word in the question
        let (to_us, answers) = mpsc::channel();
        let (id, shown) = {
            let mut s = self.state.hold();
            let same = s.offers.values().filter(|o| o.remote == remote).count();
            let refused = if s.window.is_none() || s.mode == Mode::Off {
                Some("we are not receiving".into())
            } else if s.mode == Mode::Contacts && !may_ask {
                if s.is_news(&remote) {
                    let kind = device_kind(&offer.model, &offer.sender);
                    (self.tell)("RequestRefused", vec![crate::names::shown(&offer.sender, "", MAX_NAME_CHARS).into(), kind.into()]);
                }
                Some("we do not know it".into())
            } else if !auto && (s.offers.len() >= MAX_OFFERS || same >= MAX_OFFERS_PER_PEER) {
                Some(format!("{} requests are waiting already, {same} of them its own", s.offers.len()))
            } else {
                None
            };
            if let Some(why) = refused {
                log::info!("Request from {}: declined, {why}", shown_name(&offer.sender));
                return false;
            }
            let id = s.new_id('o');
            shown["id"] = id.as_str().into();
            if !auto {
                let held = Held { shown: shown.clone(), remote: remote.clone(), until: Instant::now() + self.options.times.ask, answer: to_us };
                (self.tell)("OfferAdded", vec![held.json()]);
                s.offers.insert(id.clone(), held);
            }
            (id, shown)
        };
        let sender = shown["sender"].as_str().unwrap_or_default();
        log::info!("Request {id} from {sender} ({}, known: {known}, let in without asking: {auto}): {} file(s), {} item(s), {} bytes",
                   shown_name(&offer.model), offer.files.len(), offer.items.len(), offer.total);
        let answer = if auto { Answer { accept: true, trust: false } } else { self.wait_for_answer(&id, &answers, gone) };
        if !answer.accept {
            return false;
        }
        if answer.trust {
            self.trust(&Trust { name: sender, model: &shown_name(&offer.model), sender_id: &offer.sender_id, auto_accept: true, ..Trust::default() });
        }
        let mut s = self.state.hold();
        if s.on.is_none() {
            return false; // turned off right after the answer
        }
        let only_items = offer.files.is_empty() && !offer.items.is_empty();
        let mut t = Transfer::new(s.new_id('t'), if only_items { Stage::Done } else { Stage::Receiving });
        t.peer = sender.into();
        t.peer_id = s.sender(&remote).1;
        t.files = shown["files"].as_array().into_iter().flatten().filter_map(|f| f["name"].as_str().map(String::from)).collect();
        t.asked = shown["count"].as_u64().map_or(0, |n| n as usize);
        (t.total, t.trusted, t.by_hand) = (offer.total, known || answer.trust, !auto);
        t.has_link = offer.files.iter().any(is_link);
        if !only_items {
            t.accepted = true;
            offer.grant = Some(self.grants.grant(&remote, &offer.files, &t.id));
        }
        t.remote = remote;
        let id = t.id.clone();
        self.add_transfer(&mut s, t);
        self.tell_handoffs(&s.transfers[&id], &handoff_items(&offer.items), only_items);
        true
    }
}

// --------------------------------------------------------------------------------------------- one that we send

struct Sending {
    id: String,
    files: Bundle,
    cancelled: Arc<Event>,
    /// The person at the other end has the question on the screen: never bring up a second one
    asked: bool,
}

impl Sending {
    fn run(mut self, engine: &Engine, peer: Peer) {
        let result = unless_it_panics(|| {
            engine.know(peer.ipv6);
            self.over_any(engine, peer)
        });
        let cancelled = self.cancelled.is_set();
        engine.change(&self.id, |t| {
            t.stop = None;
            match result {
                Ok(()) => {
                    t.done = t.total;
                    t.now(Stage::Done, "");
                }
                Err(_) if cancelled => t.now(Stage::Cancelled, ""),
                Err(Error::Declined) => t.now(Stage::Declined, ""),
                Err(e) => {
                    log::warn!("Sending {} to {} failed: {e}", t.id, t.peer);
                    t.now(Stage::Failed, self.explain(&e, t));
                }
            }
        });
    }

    /// Over HTTPS first: an Apple device takes HTTP/3 only from devices it is paired with.
    fn over_any(&mut self, engine: &Engine, mut peer: Peer) -> Result<()> {
        let times = &engine.options.times;
        let give_up = Instant::now() + times.refused_for;
        let error = loop {
            let Some(to) = engine.address(&peer, peer.port) else { return Err(Error::bad("AWDL is off")) };
            let link = Https::new(to, Duration::from_secs(30));
            let Err(e) = self.over(engine, link.stop(), link, false) else { return Ok(()) };
            if self.asked || self.cancelled.is_set() {
                return Err(e);
            }
            if !refused(&e) || Instant::now() >= give_up {
                break e;
            }
            log::info!("{} takes no connections yet: trying again", peer.shown_name());
            engine.ask_for_peers(); // it may have another port by now
            if self.cancelled.wait(times.refused_again) {
                return Err(Error::Cancelled);
            }
            if let Some(now) = engine.state.hold().peers.get(&peer.id) {
                peer = now.clone();
            }
        };
        let port = engine.state.hold().on.as_ref().map_or(0, |on| engine.quic_port_of(on, &peer.host));
        let port = if port == 0 { peer.quic_port } else { port };
        let Some(to) = engine.address(&peer, port).filter(|_| port != 0) else { return Err(error) };
        log::info!("Sending {} over HTTPS failed ({error}): trying HTTP/3", self.id);
        let link = H3::new(to, Duration::from_secs(5));
        match self.over(engine, link.stop(), link, true) {
            Err(e) if !self.asked && !self.cancelled.is_set() => {
                log::info!("Sending {} over HTTP/3 failed too: {e}", self.id);
                Err(error)
            }
            other => other,
        }
    }

    fn over<L: http::Link>(&mut self, engine: &Engine, stop: Arc<Stop>, link: L, h3: bool) -> Result<()> {
        let sender = {
            let mut s = engine.state.hold();
            if self.cancelled.is_set() {
                return Err(Error::Cancelled);
            }
            let sender = engine.as_sender(&s);
            if let Some(t) = s.transfers.get_mut(&self.id) {
                t.stop = Some(Arc::new(move || stop.now())); // from here on it can be cancelled
                t.h3 = h3;
            }
            sender
        };
        let (id, asked) = (&self.id, &mut self.asked);
        let mut told: Option<Instant> = None;
        let result = Client { link, sender }.send_files(&self.files, &mut |_| {
            *asked = true;
            engine.change(id, |t| t.stage = Stage::Waiting);
        }, &mut |done, total| {
            if done >= total || told.is_none_or(|t| t.elapsed() > Duration::from_millis(250)) {
                told = Some(Instant::now());
                engine.change(id, |t| (t.stage, t.done) = (Stage::Sending, done.min(t.total)));
            }
        });
        if let Some(t) = engine.state.hold().transfers.get_mut(id) {
            t.stop = None;
        }
        result.map(drop)
    }

    /// What went wrong, for the person who sent it
    fn explain(&self, e: &Error, t: &Transfer) -> String {
        let text = e.to_string();
        if refused(e) {
            "Peer refused connection (on iPhone/iPad, set AirDrop to 'Everyone for 10 Minutes')".into()
        } else if self.asked && t.stage == Stage::Waiting && matches!(e, Error::Io(e) if e.kind() == io::ErrorKind::TimedOut) {
            format!("{} did not answer the request", t.peer)
        } else if !self.asked && text.starts_with("TCP connect") {
            format!("Can’t reach {}: it may be asleep, locked or too far away", t.peer)
        } else {
            text
        }
    }
}

impl Engine {
    fn address(&self, peer: &Peer, port: u16) -> Option<SocketAddrV6> {
        Some(SocketAddrV6::new(peer.ipv6, port, 0, self.state.hold().on.as_ref()?.interface.index))
    }
}

fn refused(e: &Error) -> bool {
    matches!(e, Error::Io(e) if e.kind() == io::ErrorKind::ConnectionRefused)
}

// --------------------------------------------------------------------------------------------- what a request says

/// A request for the desktop, still without its ID. All of it is the sender's word, made fit to be shown. `count`
/// is the true number of files; of very many only some are there by name.
fn shown_offer(o: &http::Offer, known: bool) -> Value {
    let text = |v: &Value| match v {
        Value::Null => String::new(),
        Value::String(t) => t.clone(),
        other => other.to_string(),
    };
    let mut types = HashSet::new();
    let some = o.files.iter().enumerate().filter_map(|(i, f)| {
        let kind = shown(&text(&f["FileType"]), "", 100);
        // One of each type is always there: "300 photos" with a program among them are not 300 photos. The type is
        // the sender's word, so the ending counts too
        let ending = f["FileName"].as_str().and_then(|n| n.rsplit_once('.')).map(|(_, e)| e.to_lowercase());
        let first = types.insert((kind.clone(), ending));
        (i < MAX_SHOWN || first).then(|| json!({"name": shown(&text(&f["FileName"]), "", 255), "type": kind, "is_dir": f["FileIsDirectory"] == true}))
    });
    let mut files: Vec<Value> = some.take(2 * MAX_SHOWN).collect();
    if let Some(last) = files.get_mut(2 * MAX_SHOWN - 1) {
        last["type"] = "".into(); // there may be more types than we looked at
    }
    if files.is_empty() {
        files.extend(o.items.iter().take(MAX_SHOWN).map(|item| {
            let label = ["URL", "String", "Title"].iter().filter_map(|key| item[key].as_str()).find(|t| !t.is_empty());
            json!({"name": shown(label.or(item.as_str()).unwrap_or("Link"), "Link", 120), "type": "public.url", "is_dir": false})
        }));
    }
    let (sender, model) = (shown(&o.sender, "Unknown", MAX_NAME_CHARS), shown(&o.model, "Unknown", MAX_NAME_CHARS));
    json!({
        "id": "", "sender": sender, "model": model, "sender_id": shown(&o.sender_id, "", 255), "trusted": known, "kind": device_kind(&model, &sender),
        "files": files, "count": if o.files.is_empty() { o.items.len() } else { o.files.len() },
        "icon": base64(&o.icon), "total": o.total, "expires_in": 0,
    })
}

/// A file that is a link: what a Mac makes of one, or we
fn is_link(file: &Value) -> bool {
    file["FileName"].as_str().is_some_and(|n| n.to_lowercase().ends_with(".webloc")) || file["FileType"] == "com.apple.web-internet-location"
}

fn is_url(text: &str) -> bool {
    text.starts_with("http://") || text.starts_with("https://")
}

/// The links and texts that came with a request
fn handoff_items(items: &[Value]) -> Vec<(&'static str, String)> {
    let kind = |text: &str| if is_url(text) { "url" } else { "text" };
    items.iter().filter_map(|item| {
        let word = |key: &str| item[key].as_str().filter(|t| !t.is_empty());
        if let Some(text) = item.as_str() {
            return Some((kind(text), text.into()));
        }
        if let Some(url) = word("URL").or_else(|| word("url")) {
            return Some(("url", url.into()));
        }
        let text = word("String").or_else(|| word("Text")).or_else(|| word("Title"))?;
        Some((kind(text), text.into()))
    }).collect()
}

/// The addresses in the bookmarks among these files
fn links_in(files: &[PathBuf]) -> Vec<(&'static str, String)> {
    let read = |path: &Path| {
        let is = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("webloc"));
        if !is || !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() <= MAX_WEBLOC) {
            return None;
        }
        plist::webloc_url(&std::fs::read(path).ok()?).filter(|url| !url.is_empty())
    };
    files.iter().filter_map(|path| Some(("url", read(path)?))).collect()
}

/// A UUID that is always the same for the same words
fn uuid(words: &[u8]) -> String {
    let mut b = sha256(words);
    (b[6], b[8]) = (b[6] & 0x0f | 0x40, b[8] & 0x3f | 0x80);
    let hex = crate::util::hex(&b[..16]).to_uppercase();
    [&hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]].join("-")
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
