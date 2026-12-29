// SPDX-License-Identifier: GPL-2.0-only
//! What the interface knows and does. No threads, no input or output: a message goes in, effects
//! come out, so all of it runs in tests. run.rs carries the effects out.

use crate::text;
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;

/// What comes in
#[derive(Debug)]
pub enum Msg {
    /// From the window, the popup or the widget
    Ui { name: String, args: Value },
    /// The service is there (again), and this is all it knows:
    /// {state, trusted, contacts, peers, offers, transfers}
    Up(Value),
    /// The service is there and has begun to answer, but may be waiting until somebody has typed a password
    Asking,
    /// The service is gone or was never there, and why
    Down(String),
    /// The service is there, but this session may not use it
    NotAllowed(String),
    /// Something changed in the service
    Signal { name: String, args: Vec<Value> },
    Reply { tag: u64, result: Result<Value, String> },
    /// The panel icon: a menu item's name, or "activate:X:Y"
    Tray(String),
    /// A button of a notification, "" for the notification itself
    Notice { key: String, action: String, token: String },
    /// The session helper: shared clipboard and second display
    Helper(Value),
    /// From the desktop's dialog for files: none if the user did not want to; nothing at all if the
    /// desktop has no such dialog
    Chosen { number: u64, files: Option<Vec<String>> },
    Tick,
}

/// What is to be done
#[derive(Debug, Clone, PartialEq)]
pub enum Effect {
    /// For the interface; see docs/ui.md for the kinds
    Emit(Value),
    Call { tag: u64, method: &'static str, args: Value },
    SendFiles { tag: u64, peer: String, paths: Vec<PathBuf> },
    Notify { key: String, title: String, body: String, actions: Vec<(String, String)>, urgent: bool },
    Unnotify(String),
    Tray(Value),
    Helper(Value),
    RemoveDir(PathBuf),
    /// The desktop's dialog for files or a folder
    Choose { number: u64, folder: bool, title: &'static str, accept: &'static str },
    /// Show a received file in the file manager
    Reveal { path: PathBuf, token: String },
}

/// What a front-end asked for and may have to be asked for again
#[derive(Debug, Clone)]
pub struct Parcel {
    files: Vec<PathBuf>,
    text: String,
    title: String,
    /// A folder of ours with a picture from the clipboard, to be removed afterwards
    cleanup: Option<PathBuf>,
    /// The widget and the program both have it
    both: bool,
}

impl Parcel {
    fn names(&self) -> Vec<String> {
        self.files.iter().map(|p| p.file_name().map_or(String::new(), |n| n.to_string_lossy().into())).collect()
    }
}

/// What a reply belongs to
#[derive(Debug)]
enum Waiting {
    /// Tell the user only if it went wrong; `hope` is what the switch showed meanwhile
    Quiet { hope: Option<&'static str> },
    /// The answer to a request: it is there again if the service did not hear the answer, unless it is over
    Answer { offer: Option<Value>, yes: bool },
    Sent { parcel: Parcel, instead_of: String },
    Contacts,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Role {
    /// The window, the popup and the panel icon: also notifies, copies and runs the helper
    App,
    /// Inside Plasma's panel, next to an App
    Widget,
}

#[derive(Clone, PartialEq)]
enum Choice {
    /// For a device, or "" if that is chosen afterwards
    Files(String),
    /// The Apple account's files, for the shared clipboard
    Import,
}

impl Choice {
    fn words(&self) -> (&'static str, &'static str) {
        match self {
            Choice::Files(peer) if peer.is_empty() => ("Choose files, then a device", "Choose"),
            Choice::Files(_) => ("Choose files to send", "Send"),
            Choice::Import => ("Folder with the files from your Mac", "Import"),
        }
    }
}

const ACTIVE: [&str; 3] = ["waiting", "sending", "receiving"];
const NEWS: f64 = 12.0; // seconds a device's circle says how its last transfer ended
const LINGER: f64 = 5.0; // seconds of looking for devices after the last view closed
const NEAR_WAIT: f64 = 6.0; // seconds a device named on the command line has to be found
const AGAIN_WAIT: f64 = 25.0; // seconds of looking for a device that gets something once more
const NAMESAKE_WAIT: f64 = 10.0; // seconds of looking after which one that only has the same name will do
const MAX_HANDED_OVER: usize = 500; // files on one command line
const RECENT: usize = 30;

pub struct App {
    pub role: Role,
    clock12: bool,
    helper: bool,
    tray: bool,
    now: f64,
    up: Option<Result<(), String>>,
    not_allowed: bool,
    state: Map<String, Value>,
    /// What the user just chose, shown until the service says what is
    hope: HashMap<&'static str, Value>,
    peers: Vec<Value>,
    offers: Vec<Value>,
    transfers: Vec<Value>, // the newest first
    trusted: Vec<Value>,
    contacts: Vec<Value>,
    meters: HashMap<String, text::RateMeter>,
    ended: HashMap<String, f64>,
    copied: HashSet<String>,
    pending: Option<Parcel>,
    sent: HashMap<String, Parcel>,
    waiting: HashMap<u64, Waiting>,
    next_tag: u64,
    views: BTreeSet<String>,
    focused: bool,
    browsing: bool,
    /// Since when the list of devices has been filling
    looking_since: f64,
    stop_browse: Option<f64>,
    /// The device named on the command line, and how long to look for it
    send_when_near: Option<(String, f64)>,
    /// Transfers that are to go once more, and how long to look for their devices
    again_when_near: Vec<(String, f64)>,
    /// Who the files are for that are being chosen, and the number of that dialog
    choice: Option<Choice>,
    choices: u64,
    clip: Value,
    /// Apple devices that say they are the user's and cannot prove it: ID and name
    asking: Vec<(String, String)>,
    display: Value,
    shown: HashMap<&'static str, Value>,
    out: Vec<Effect>,
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

fn n(v: &Value, key: &str) -> u64 {
    v[key].as_u64().unwrap_or_else(|| v[key].as_f64().unwrap_or(0.0).max(0.0) as u64)
}

fn b(v: &Value, key: &str) -> bool {
    v[key].as_bool().unwrap_or(false)
}

fn rows(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}

fn active(t: &Value) -> bool {
    ACTIVE.contains(&s(t, "state"))
}

fn is_link(text: &str) -> bool {
    let low = text.get(..8).unwrap_or(text).to_ascii_lowercase();
    (low.starts_with("https://") || low.starts_with("http://")) && !text.contains(|c: char| c.is_whitespace() || c.is_control())
}

/// Is this transfer with this device? By its ID; by name only if the service did not know the ID.
fn is_with(t: &Value, peer: &Value) -> bool {
    match s(t, "peer_id") {
        "" => !s(t, "peer").is_empty() && s(t, "peer") == s(peer, "name"),
        id => id == s(peer, "id"),
    }
}

impl App {
    pub fn new(role: Role, options: &Value) -> App {
        App {
            role,
            clock12: b(options, "clock12"),
            helper: b(options, "helper"),
            tray: b(options, "tray"),
            now: 0.0,
            up: None,
            not_allowed: false,
            state: Map::new(),
            hope: HashMap::new(),
            peers: vec![],
            offers: vec![],
            transfers: vec![],
            trusted: vec![],
            contacts: vec![],
            meters: HashMap::new(),
            ended: HashMap::new(),
            copied: HashSet::new(),
            pending: None,
            sent: HashMap::new(),
            waiting: HashMap::new(),
            next_tag: 1,
            views: BTreeSet::new(),
            focused: false,
            browsing: false,
            looking_since: 0.0,
            stop_browse: None,
            send_when_near: None,
            again_when_near: vec![],
            choice: None,
            choices: 0,
            clip: Value::Null,
            asking: vec![],
            display: json!({"state": "off"}),
            shown: HashMap::new(),
            out: vec![],
        }
    }

    /// One message, and what is to be done about it. `now` is seconds on a clock that never jumps.
    pub fn handle(&mut self, now: f64, msg: Msg) -> Vec<Effect> {
        self.now = now;
        match msg {
            Msg::Ui { name, args } => self.ui(&name, &args),
            Msg::Up(all) => self.came_up(all),
            Msg::Down(why) => self.went_down(why),
            Msg::NotAllowed(why) => {
                self.went_down(why);
                self.not_allowed = true;
            }
            Msg::Signal { name, args } => self.signal(&name, args),
            Msg::Reply { tag, result } => self.reply(tag, result),
            Msg::Tray(item) => self.tray_clicked(&item),
            Msg::Notice { key, action, token } => self.notice_clicked(&key, &action, &token),
            Msg::Helper(event) => self.helper_said(event),
            Msg::Chosen { number, files } if number == self.choices => match files {
                Some(files) => self.chosen(files),
                None => self.choose_here(),
            },
            Msg::Chosen { .. } => {} // of a dialog that another one has replaced
            Msg::Asking | Msg::Tick => {}
        }
        if self.stop_browse.is_some_and(|at| now >= at) {
            self.stop_browse = None;
            self.browse(false);
        }
        if let Some((peer, until)) = self.send_when_near.take() {
            if self.is_near(&peer) || now >= until {
                self.send_to(&peer, &json!({}));
            } else {
                self.send_when_near = Some((peer, until));
            }
        }
        if !self.again_when_near.is_empty() {
            for (id, until) in std::mem::take(&mut self.again_when_near) {
                if self.try_again(&id) {
                    self.take_back(&id); // it said "Looking for"
                } else if now >= until {
                    self.not_again(&id);
                } else {
                    self.again_when_near.push((id, until));
                }
            }
            if self.again_when_near.is_empty() {
                self.view("again", false);
            }
        }
        self.ended.retain(|_, at| now < *at + NEWS);
        self.show();
        std::mem::take(&mut self.out)
    }

    /// When handle(Tick) is wanted, if nothing else happens first
    pub fn wake_at(&self) -> Option<f64> {
        let namesake = (!self.again_when_near.is_empty()).then_some(self.looking_since + NAMESAKE_WAIT).filter(|at| *at > self.now);
        self.ended.values().map(|t| t + NEWS).chain(self.stop_browse).chain(namesake)
            .chain(self.send_when_near.iter().chain(&self.again_when_near).map(|(_, until)| *until)).min_by(f64::total_cmp)
    }

    // ------------------------------------------------------------ the service

    fn call(&mut self, method: &'static str, args: Value, what: Waiting) {
        let tag = self.next_tag;
        self.next_tag += 1;
        self.waiting.insert(tag, what);
        self.out.push(Effect::Call { tag, method, args });
    }

    fn quiet(&mut self, method: &'static str, args: Value) {
        self.call(method, args, Waiting::Quiet { hope: None });
    }

    fn came_up(&mut self, all: Value) {
        self.up = Some(Ok(()));
        self.not_allowed = false;
        self.hope.clear();
        self.state = all["state"].as_object().cloned().unwrap_or_default();
        self.trusted = rows(&all["trusted"]);
        self.contacts = rows(&all["contacts"]);
        self.peers.clear();
        self.set_peers(rows(&all["peers"]));
        let mut transfers = rows(&all["transfers"]);
        transfers.reverse();
        self.lose_transfers(&transfers);
        for t in &transfers {
            // It arrived after all, or this is another one with the same ID: no files are kept for it
            let over = self.transfers.iter().any(|x| s(x, "id") == s(t, "id") && !active(x));
            if s(t, "state") == "done" || (over && active(t)) {
                self.forget_sent(s(t, "id"));
            }
        }
        // A new service knows nothing of what is over. Here it can still be opened, or sent once more.
        transfers.extend(self.transfers.drain(..).filter(|t| !active(t)));
        let mut seen = HashSet::new();
        transfers.retain(|t| seen.insert(s(t, "id").to_string()));
        self.transfers = transfers;
        self.sort_transfers();
        let offers = rows(&all["offers"]);
        let gone: Vec<String> = self.offers.iter().map(|o| s(o, "id").to_string())
            .filter(|id| !offers.iter().any(|o| s(o, "id") == id)).collect();
        for id in gone {
            self.drop_offer(&id);
        }
        for o in offers {
            self.add_offer(o);
        }
        if self.browsing {
            self.browsing = false;
            self.browse(true); // a new service has not heard of it
        }
    }

    fn went_down(&mut self, why: String) {
        self.up = Some(Err(why));
        self.not_allowed = false;
        self.state.clear();
        self.hope.clear();
        self.peers.clear();
        self.lose_transfers(&[]);
        self.meters.clear();
        self.close_answers("");
        for id in self.offers.iter().map(|o| s(o, "id").to_string()).collect::<Vec<_>>() {
            self.drop_offer(&id);
        }
    }

    /// Those that were under way ended with the service, except the ones that `still` are
    fn lose_transfers(&mut self, still: &[Value]) {
        let lost: Vec<Value> = self.transfers.iter().filter(|t| active(t) && !still.iter().any(|x| s(x, "id") == s(t, "id"))).cloned().collect();
        for mut t in lost {
            t["state"] = "failed".into();
            t["error"] = "the AWDL service stopped".into();
            self.transfer_changed(t);
        }
    }

    /// Nobody waits for the answer to this request ("": to any) now: should it not get through, nothing is lost
    fn close_answers(&mut self, id: &str) {
        for w in self.waiting.values_mut() {
            if let Waiting::Answer { offer, .. } = w {
                offer.take_if(|o| id.is_empty() || s(o, "id") == id);
            }
        }
    }

    fn signal(&mut self, name: &str, mut args: Vec<Value>) {
        let first = if args.is_empty() { Value::Null } else { args[0].take() };
        match name {
            "StateChanged" => {
                let was = self.flag("enabled");
                self.state = first.as_object().cloned().unwrap_or_default();
                self.hope.clear();
                if !was && self.flag("enabled") {
                    self.looking_since = self.now;
                }
                if !self.flag("enabled") {
                    self.peers.clear();
                }
            }
            "PeersChanged" => self.set_peers(rows(&first)),
            "TrustedChanged" => self.trusted = rows(&first),
            "OfferAdded" => self.add_offer(first),
            "OfferClosed" => {
                let id = first.as_str().unwrap_or("").to_string();
                let had = self.offers.iter().any(|o| s(o, "id") == id);
                self.drop_offer(&id);
                self.close_answers(&id);
                if had && args.get(1).and_then(Value::as_str) == Some("expired") {
                    self.emit(json!({"t": "toast", "text": "A request timed out"}));
                }
            }
            "RequestRefused" => {
                // Anybody can call a device anything: the name must not read like words of ours
                let who = match text::plain(first.as_str().unwrap_or("")) {
                    w if w.is_empty() => "A device nearby".into(),
                    w => format!("A device called “{}”", w.replace(['“', '”', '"'], "'")),
                };
                self.tell("refused:", &format!("{who} couldn’t send: only known devices may. Let everyone in, then it can try again."),
                          vec![("everyone", "Everyone for 10 Minutes")]);
            }
            "TransferChanged" => self.transfer_changed(first),
            "TransfersCleared" => self.clear_finished(),
            "HandoffReceived" => self.handoff(&first),
            "CopyNearby" => self.to_helper(json!({"do": "hint"})),
            _ => {}
        }
    }

    fn reply(&mut self, tag: u64, result: Result<Value, String>) {
        let failed = result.as_ref().err().map(|e| text::error(e));
        match self.waiting.remove(&tag) {
            Some(Waiting::Quiet { hope }) => {
                if let (Some(key), Some(_)) = (hope, &failed) {
                    self.hope.remove(key);
                }
            }
            Some(Waiting::Answer { offer: Some(offer), .. }) if failed.is_some() => self.offers.push(offer),
            Some(Waiting::Answer { yes: true, .. }) if result == Ok(false.into()) => self.toast("That request is over: the sender has to try again"),
            Some(Waiting::Contacts) => {
                if let Ok(list) = &result {
                    self.contacts = rows(list);
                    self.toast("Saved");
                }
            }
            Some(Waiting::Sent { parcel, instead_of }) => match &result {
                Ok(id) => self.took(id.as_str().unwrap_or("").to_string(), parcel),
                // Nothing chosen is lost: it can be sent once more
                Err(_) if self.transfers.iter().any(|t| s(t, "id") == instead_of) => {
                    self.sent.insert(instead_of, parcel);
                }
                Err(_) if self.pending.is_none() => self.pending = Some(parcel),
                Err(_) => self.clean(parcel),
            },
            None => return, // of something that began by itself: nobody waits to hear how it went
            _ => {}
        }
        if let Some(why) = failed {
            self.toast(&why);
        }
    }

    fn set_peers(&mut self, new: Vec<Value>) {
        // Those that are still there keep their place: nobody clicks on one and hits another
        let mut left = new;
        let mut list = vec![];
        for old in &self.peers {
            if let Some(i) = left.iter().position(|p| s(p, "id") == s(old, "id")) {
                list.push(left.remove(i));
            }
        }
        list.extend(left);
        self.peers = list;
    }

    // ------------------------------------------------------------- requests

    fn add_offer(&mut self, o: Value) {
        let id = s(&o, "id").to_string();
        if id.is_empty() || self.offers.iter().any(|x| s(x, "id") == id) {
            return;
        }
        // On the settings page nobody sees it, even with the window in front
        let settings = self.views.contains("settings") && !self.views.iter().any(|v| matches!(v.as_str(), "window" | "popup"));
        if self.role == Role::App && (!self.focused || settings) {
            let mut actions = vec![("decline".into(), "Decline".into()), ("accept".into(), "Accept".into())];
            if !b(&o, "trusted") {
                actions.push(("trust".into(), "Accept & Trust".into()));
            }
            self.out.push(Effect::Notify {
                key: format!("offer:{id}"),
                title: sender_of(&o),
                body: format!("Would like to share {}", offer_what(&o)),
                actions,
                urgent: true,
            });
        }
        self.offers.push(o);
    }

    fn drop_offer(&mut self, id: &str) {
        let before = self.offers.len();
        self.offers.retain(|o| s(o, "id") != id);
        if self.offers.len() != before && self.role == Role::App {
            self.out.push(Effect::Unnotify(format!("offer:{id}")));
        }
    }

    fn answer(&mut self, id: &str, yes: bool, trust: bool) {
        let Some(o) = self.offers.iter().find(|o| s(o, "id") == id).cloned() else { return };
        self.drop_offer(id);
        if yes && trust {
            self.call("AnswerAndTrust", json!([id, true, true]), Waiting::Answer { offer: Some(o), yes });
        } else {
            self.call("Answer", json!([id, yes]), Waiting::Answer { offer: Some(o), yes });
        }
    }

    // ------------------------------------------------------------ transfers

    fn sort_transfers(&mut self) {
        self.transfers.sort_by_key(|t| !active(t)); // stable: the newest stay first
        while self.transfers.len() > RECENT && !active(&self.transfers[self.transfers.len() - 1]) {
            let t = self.transfers.pop().unwrap();
            self.forget_sent(s(&t, "id"));
        }
    }

    fn transfer_changed(&mut self, t: Value) {
        let id = s(&t, "id").to_string();
        if id.is_empty() {
            return;
        }
        let at = self.transfers.iter().position(|x| s(x, "id") == id);
        let before = at.map_or(String::new(), |i| s(&self.transfers[i], "state").to_string());
        let state = s(&t, "state").to_string();
        if matches!(state.as_str(), "sending" | "receiving") {
            self.meters.entry(id.clone()).or_default().add(self.now, n(&t, "done"));
        } else {
            self.meters.remove(&id);
        }
        match at {
            Some(i) => self.transfers[i] = t.clone(),
            None => {
                self.same_again(&t);
                self.transfers.insert(0, t.clone());
            }
        }
        if state == before {
            return;
        }
        self.sort_transfers();
        if active(&t) {
            self.ended.remove(&id);
            if !before.is_empty() && !ACTIVE.contains(&before.as_str()) {
                // Nothing begins twice: this is another one, of a service that counts from the start again
                self.forget_sent(&id);
                self.copied.remove(&id);
            }
            return;
        }
        self.ended.insert(id.clone(), self.now);
        if state == "done" {
            self.forget_sent(&id);
        }
        if self.role == Role::App {
            self.transfer_ended(&id, &t, &state);
        } else if let (Some(parcel), "failed" | "declined") = (self.sent.get_mut(&id), &*state) {
            // The program next to us tells the user, and needs the files for its "Try Again"
            if (1..=MAX_HANDED_OVER).contains(&parcel.files.len()) {
                parcel.both = true;
                let files = parcel.files.iter().map(|f| Value::from(crate::paths::to_url(f)));
                let args: Vec<Value> = ["--failed".into(), id.into()].into_iter().chain(files).collect();
                self.emit(json!({"t": "launch", "args": args}));
            }
        }
    }

    /// Widget and program both have the files of what the widget could not send. A new transfer that neither
    /// asked for here nor differs from the one that failed is the other's "Try Again": the files belong to it
    /// now, and nobody sends them a second time.
    fn same_again(&mut self, new: &Value) {
        let id = s(new, "id");
        let ours = self.sent.contains_key(id) || self.waiting.values().any(|w| matches!(w, Waiting::Sent { .. }));
        if ours || s(new, "direction") != "out" {
            return;
        }
        let same = |old: &&Value| {
            // It may be back under a new ID; one that is still there under the old one is another device
            let device = s(old, "peer_id") == s(new, "peer_id")
                || (s(old, "peer") == s(new, "peer") && !self.peers.iter().any(|p| s(p, "id") == s(old, "peer_id")));
            let both = self.sent.get(s(old, "id")).is_some_and(|p| p.both); // nobody else can try the others again
            both && device && !active(old) && ["direction", "files", "count", "total"].iter().all(|k| old[k] == new[k])
        };
        let Some(old) = self.transfers.iter().find(same).map(|t| s(t, "id").to_string()) else { return };
        if let Some(parcel) = self.sent.remove(&old) {
            self.sent.insert(id.into(), parcel);
        }
        self.take_back(&old);
    }

    /// The message about how a transfer ended: what it offers is done, or no longer possible
    fn take_back(&mut self, id: &str) {
        if self.role == Role::App {
            self.out.push(Effect::Unnotify(format!("done:{id}")));
        }
    }

    /// From the widget: what it could not send. This may be here before the service's own word that it failed.
    fn take_failed(&mut self, id: &str, files: &[Value], cwd: &str) {
        let ours = |t: &&Value| s(t, "id") == id && s(t, "direction") == "out" && s(t, "state") != "done";
        let Some(t) = self.transfers.iter().find(ours).cloned() else { return };
        let files: Vec<PathBuf> = files.iter().filter_map(|f| crate::paths::from_url(f.as_str()?, cwd)).collect();
        if self.sent.contains_key(id) || files.is_empty() {
            return;
        }
        self.sent.insert(id.into(), Parcel { files, text: String::new(), title: String::new(), cleanup: None, both: true });
        if !active(&t) {
            self.transfer_ended(id, &t, s(&t, "state"));
        }
    }

    fn transfer_ended(&mut self, id: &str, t: &Value, state: &str) {
        let who = text::plain(s(t, "peer"));
        let what = transfer_what(t);
        let why = match s(t, "error") {
            "" => String::new(),
            e => format!(". {}", text::plain(&text::error(e))),
        };
        if s(t, "direction") == "in" {
            if state != "done" {
                if state == "failed" {
                    self.tell(&format!("done:{id}"), &format!("{what} from {who} didn’t arrive{why}"), vec![]);
                }
                return;
            }
            let paths = rows(&t["paths"]);
            // What one of my own devices sends is meant to be pasted
            let copy = b(t, "trusted") && !paths.is_empty() && self.copied.insert(id.to_string());
            if copy {
                self.copy(json!({"paths": paths}));
            }
            let text = if copy { format!("Received and copied {what} from {who}") } else { format!("Received {what} from {who}") };
            let actions = if paths.is_empty() { vec![] } else { vec![("open", "Open"), ("folder", "Show in Folder")] };
            self.tell(&format!("done:{id}"), &text, actions);
        } else {
            let text = match state {
                "done" => format!("Sent {what} to {who}"),
                "declined" => format!("{who} declined {what}"),
                "failed" => format!("Couldn’t send {what} to {who}{why}"),
                _ => return, // cancelled: here, by the user
            };
            let actions = if self.sent.contains_key(id) { vec![("retry", "Try Again")] } else { vec![] };
            self.tell(&format!("done:{id}"), &text, actions);
        }
    }

    /// The service took it and gave it an ID: keep what is needed to send it again until it arrived
    fn took(&mut self, id: String, parcel: Parcel) {
        let arrived = self.transfers.iter().any(|t| s(t, "id") == id && s(t, "state") == "done");
        if id.is_empty() || arrived {
            self.clean(parcel);
        } else {
            self.sent.insert(id, parcel);
        }
    }

    fn clean(&mut self, parcel: Parcel) {
        if let Some(dir) = parcel.cleanup {
            self.out.push(Effect::RemoveDir(dir));
        }
    }

    fn forget_sent(&mut self, id: &str) {
        if let Some(parcel) = self.sent.remove(id) {
            self.clean(parcel);
        }
    }

    fn send(&mut self, peer: &str, parcel: Parcel, instead_of: String) {
        if parcel.files.is_empty() {
            let args = json!([peer, parcel.text, parcel.title]);
            self.call("SendText", args, Waiting::Sent { parcel, instead_of });
            return;
        }
        let tag = self.next_tag;
        self.next_tag += 1;
        self.out.push(Effect::SendFiles { tag, peer: peer.into(), paths: parcel.files.clone() });
        self.waiting.insert(tag, Waiting::Sent { parcel, instead_of });
    }

    /// Once more, to the same device. Without a window nobody has looked for devices: then that comes first.
    fn retry(&mut self, id: &str) {
        if self.try_again(id) {
            return self.take_back(id);
        }
        if !matches!(self.up, Some(Ok(()))) || !self.flag("enabled") {
            return self.not_again(id);
        }
        self.view("again", true);
        self.again_when_near.retain(|(x, _)| x != id);
        self.again_when_near.push((id.into(), self.now + AGAIN_WAIT));
        self.tell_of(id, &format!("Looking for {}…", self.who(id)), vec![]);
    }

    /// Why nothing was sent once more. The files are still there: with the button for another try.
    fn not_again(&mut self, id: &str) {
        let why = if !matches!(self.up, Some(Ok(()))) {
            "The AWDL service isn’t running".into()
        } else if self.flag("enabled") {
            format!("{} is not nearby", self.who(id))
        } else if self.word("status") == "starting" {
            "AWDL is still starting".into()
        } else {
            "AWDL is off".to_string()
        };
        self.tell_of(id, &why, vec![("retry", "Try Again")]);
    }

    fn who(&self, id: &str) -> String {
        self.transfers.iter().find(|t| s(t, "id") == id).map_or(String::new(), |t| text::plain(s(t, "peer")))
    }

    /// False if the device is not there (yet)
    fn try_again(&mut self, id: &str) -> bool {
        let Some(t) = self.transfers.iter().find(|t| s(t, "id") == id && !active(t) && self.sent.contains_key(id)) else { return true };
        let mut near: Vec<&Value> = self.peers.iter().filter(|p| s(p, "id") == s(t, "peer_id")).collect();
        // A device can come back under a new ID. But the one that is meant may only be slower than its
        // namesake, and many are just called "iPhone": so not before all have had the time to turn up.
        if near.is_empty() && self.browsing && self.now >= self.looking_since + NAMESAKE_WAIT {
            near = self.peers.iter().filter(|p| b(p, "resolved") && s(p, "name") == s(t, "peer")).collect();
        }
        match near[..] {
            [] => return false,
            [peer] => {
                let peer = s(peer, "id").to_string();
                if let Some(parcel) = self.sent.remove(id) {
                    self.send(&peer, parcel, id.into());
                }
            }
            // One of these it is, and only the user knows which
            _ => {
                let many = format!("{} devices here are called {}", near.len(), text::plain(s(t, "peer")));
                if self.pending.is_some() {
                    self.toast(&format!("{many}. Send what waits first, then try again"));
                } else {
                    self.pending = self.sent.remove(id);
                    self.toast(&format!("{many}: choose one"));
                }
                if !self.is_seen() {
                    self.emit(json!({"t": "window", "page": "main"}));
                }
            }
        }
        true
    }

    fn clear_finished(&mut self) {
        for t in self.transfers.iter().filter(|t| !active(t)).map(|t| s(t, "id").to_string()).collect::<Vec<_>>() {
            self.forget_sent(&t);
        }
        self.transfers.retain(active);
    }

    fn paths_of(&self, id: &str) -> Vec<Value> {
        self.transfers.iter().find(|t| s(t, "id") == id).map_or(vec![], |t| rows(&t["paths"]))
    }

    fn open_received(&mut self, id: &str, how: &str, token: &str) {
        if let Some(path) = self.paths_of(id).first().and_then(Value::as_str) {
            if how == "open" {
                self.emit(json!({"t": "open", "url": crate::paths::to_url(path.as_ref()), "token": token}));
            } else {
                self.out.push(Effect::Reveal { path: path.into(), token: token.into() });
            }
        }
    }

    // ---------------------------------------------------- words to the user

    fn emit(&mut self, v: Value) {
        self.out.push(Effect::Emit(v));
    }

    /// Is anything of ours open? A dialog is the desktop's, and "again" is nothing to look at.
    fn is_seen(&self) -> bool {
        self.views.iter().any(|v| v != "dialog" && v != "again")
    }

    fn toast(&mut self, text: &str) {
        if !self.is_seen() {
            return self.tell("toast:", text, vec![]); // nothing is open that could show it
        }
        self.emit(json!({"t": "toast", "text": text}));
    }

    /// About a transfer that is over: where its end was told
    fn tell_of(&mut self, id: &str, text: &str, actions: Vec<(&str, &str)>) {
        let key = format!("done:{id}");
        if self.is_seen() {
            self.toast_with(&key, text, &actions);
        } else {
            self.tell(&key, text, actions);
        }
    }

    fn toast_with(&mut self, key: &str, text: &str, actions: &[(&str, &str)]) {
        let button = actions.first().map(|(name, label)| json!({"key": key, "action": name, "label": label}));
        self.emit(json!({"t": "toast", "text": text, "button": button}));
    }

    /// In the window if the user is looking at it, else as a notification
    fn tell(&mut self, key: &str, text: &str, actions: Vec<(&str, &str)>) {
        if self.focused {
            self.toast_with(key, text, &actions);
        } else if self.role == Role::App {
            self.out.push(Effect::Notify {
                key: key.into(),
                title: "AWDL".into(),
                body: text.into(),
                actions: actions.into_iter().map(|(a, l)| (a.into(), l.into())).collect(),
                urgent: false,
            });
        }
    }

    /// The helper reaches the clipboard without a window; without it the interface tries
    fn copy(&mut self, what: Value) {
        if b(&self.clip, "connected") {
            let mut m = what;
            m["do"] = "copy".into();
            self.to_helper(m);
        } else {
            let mut m = what;
            m["t"] = "copy".into();
            self.emit(m);
        }
    }

    fn to_helper(&mut self, what: Value) {
        if self.helper && self.role == Role::App {
            self.out.push(Effect::Helper(what));
        }
    }

    /// Nobody would take the answer any more.
    fn drop_questions(&mut self) {
        for (id, _) in std::mem::take(&mut self.asking) {
            self.out.push(Effect::Unnotify(format!("allow:{id}")));
        }
    }

    /// What the user says to a device that says it is theirs
    fn allow(&mut self, id: &str, yes: bool) {
        self.asking.retain(|(asks, _)| asks != id);
        self.out.push(Effect::Unnotify(format!("allow:{id}")));
        self.to_helper(json!({"do": "allow", "id": id, "yes": yes}));
    }

    fn handoff(&mut self, item: &Value) {
        let value = s(item, "value").to_string();
        if value.is_empty() || self.role != Role::App {
            return;
        }
        let who = match text::plain(s(item, "sender")) {
            w if w.is_empty() => "a device nearby".into(),
            w => w,
        };
        self.copy(json!({"text": value}));
        let link = is_link(&value) && s(item, "kind") == "url";
        if link && b(item, "auto_open") {
            self.emit(json!({"t": "open", "url": value}));
            self.tell("handoff:", &format!("Opened and copied a link from {who}"), vec![]);
        } else if link {
            let short: String = value.chars().take(100).collect();
            self.tell(&format!("link:{value}"), &format!("Copied a link from {who}: {short}"), vec![("open", "Open")]);
        } else {
            self.tell("handoff:", &format!("Copied text from {who}"), vec![]);
        }
    }

    fn notice_clicked(&mut self, key: &str, action: &str, token: &str) {
        let (kind, id) = key.split_once(':').unwrap_or((key, ""));
        match (kind, action) {
            ("offer", "accept") => self.answer(id, true, false),
            ("offer", "trust") => self.answer(id, true, true),
            ("offer", "decline") => self.answer(id, false, false),
            ("link", "open") if is_link(id) => self.emit(json!({"t": "open", "url": id, "token": token})),
            ("done", "open" | "folder") => self.open_received(id, action, token),
            ("done", "retry") => self.retry(id),
            ("allow", "yes" | "no") => self.allow(id, action == "yes"),
            ("refused", "everyone") => self.ui("mode", &json!({"mode": "everyone", "seconds": 600})),
            _ => self.emit(json!({"t": "window", "page": "main", "token": token})),
        }
    }

    // -------------------------------------------------------- the interface

    fn ui(&mut self, name: &str, a: &Value) {
        let id = s(a, "id").to_string();
        match name {
            "view" => self.view(s(a, "name"), b(a, "on")),
            "focus" => self.focused = b(a, "on"),
            // Any call will do: polkit asks for a password, and then the service is there
            "allow" => self.quiet("GetTrusted", json!([])),
            "power" => {
                self.hope.insert("wanted", a["on"].clone());
                self.call("SetEnabled", json!([b(a, "on")]), Waiting::Quiet { hope: Some("wanted") });
            }
            "mode" => {
                self.hope.insert("receive_mode", json!([s(a, "mode"), n(a, "seconds") > 0]));
                self.call("SetReceiveMode", json!([s(a, "mode"), n(a, "seconds")]), Waiting::Quiet { hope: Some("receive_mode") });
            }
            "rename" => {
                let name = text::plain(s(a, "name"));
                if name.is_empty() || name.chars().count() > 63 {
                    self.toast(if name.is_empty() { "The name can’t be empty" } else { "The name can be at most 63 characters" });
                } else if self.state.get("name").and_then(Value::as_str) != Some(&name) {
                    self.hope.insert("name", name.clone().into());
                    self.call("SetName", json!([name]), Waiting::Quiet { hope: Some("name") });
                }
            }
            "contacts" => self.call("SetContacts", json!([a["list"]]), Waiting::Contacts),
            "answer" => self.answer(&id, b(a, "yes"), b(a, "trust")),
            "untrust" => self.quiet("UntrustDevice", json!([id])),
            "pick" => self.pick(a),
            "unpick" => {
                if let Some(p) = self.pending.take() {
                    self.clean(p);
                }
            }
            "send" => self.send_to(&id, a),
            "choose" => self.choose(if b(a, "folder") { Choice::Import } else { Choice::Files(id) }),
            "chosen" => self.chosen(rows(&a["files"]).iter().filter_map(|f| f.as_str().map(String::from)).collect()),
            "retry" => self.retry(&id),
            "cancel" => self.quiet("Cancel", json!([id])),
            "clear" => {
                self.clear_finished();
                self.quiet("ClearFinished", json!([]));
            }
            "open" | "folder" => self.open_received(&id, name, ""),
            "copy" => {
                let paths = self.paths_of(&id);
                if !paths.is_empty() {
                    self.copy(json!({"paths": paths}));
                    self.toast("Copied");
                }
            }
            "copy_text" => {
                self.copy(json!({"text": a["text"]}));
                self.toast("Copied");
            }
            "notice" => self.notice_clicked(s(a, "key"), s(a, "action"), ""),
            "tray" => self.tray_clicked(&id),
            "args" => self.arguments(a),
            "helper" => {
                match s(a, "do") {
                    "display" => self.display = json!({"state": if b(a, "on") { "starting" } else { "off" }}),
                    "allow" => return self.allow(&id, b(a, "yes")),
                    _ => {}
                }
                self.to_helper(a.clone());
            }
            "display_send" => {
                let url = s(&self.display, "url").to_string();
                if !url.is_empty() {
                    self.pick(&json!({"text": url, "title": "Aurora Display"}));
                }
            }
            _ => debug_assert!(false, "the interface asked for {name}"),
        }
    }

    fn pick(&mut self, a: &Value) {
        let text = s(a, "text").to_string();
        let mut parcel = Parcel {
            files: vec![],
            title: match s(a, "title") {
                "" => "Clipboard".into(),
                t => t.into(),
            },
            text,
            cleanup: a["cleanup"].as_str().map(PathBuf::from),
            both: false,
        };
        let mut missing = String::new();
        for f in rows(&a["files"]).iter().filter_map(Value::as_str) {
            match crate::paths::from_url(f, s(a, "cwd")) {
                Some(p) if p.exists() => parcel.files.push(p),
                _ => missing = text::plain(f.rsplit(['/', '\\']).next().unwrap_or(f)),
            }
        }
        if !missing.is_empty() {
            self.toast(&format!("Can’t send {missing}: there is no such file here"));
        }
        if parcel.files.is_empty() && parcel.text.is_empty() {
            return self.clean(parcel);
        }
        match self.pending.take() {
            // More files dropped on the window join those that wait there
            Some(mut old) if b(a, "add") && !old.files.is_empty() && !parcel.files.is_empty() => {
                parcel.files.retain(|p| !old.files.contains(p));
                old.files.append(&mut parcel.files);
                self.pending = Some(old);
            }
            old => {
                if let Some(old) = old {
                    self.clean(old);
                }
                self.pending = Some(parcel);
            }
        }
    }

    fn is_near(&self, peer: &str) -> bool {
        self.peers.iter().any(|p| s(p, "id") == peer)
    }

    /// To a device: the files named here, else those that wait, else ask for some
    fn send_to(&mut self, peer: &str, a: &Value) {
        if !self.is_near(peer) {
            return self.toast("That device is no longer nearby");
        }
        if !a["files"].is_null() {
            let kept = self.pending.take();
            self.pick(a);
            let parcel = std::mem::replace(&mut self.pending, kept);
            if let Some(parcel) = parcel {
                self.send(peer, parcel, String::new());
            }
        } else if let Some(parcel) = self.pending.take() {
            self.send(peer, parcel, String::new());
        } else {
            self.choose(Choice::Files(peer.into()));
        }
    }

    /// Somebody looks at the devices, or not any more
    fn view(&mut self, name: &str, on: bool) {
        if on {
            self.views.insert(name.into());
            self.stop_browse = None;
            self.browse(true);
        } else if self.views.remove(name) && self.views.is_empty() && self.browsing {
            self.stop_browse = Some(self.now + LINGER);
        }
    }

    fn choose(&mut self, what: Choice) {
        let (title, accept) = what.words();
        self.choices += 1;
        self.view("dialog", what != Choice::Import); // the devices stay while it is open
        self.out.push(Effect::Choose { number: self.choices, folder: what == Choice::Import, title, accept });
        self.choice = Some(what);
    }

    /// The desktop has no dialog: the interface shows one, and says "chosen"
    fn choose_here(&mut self) {
        if let Some(what) = &self.choice {
            let (title, accept) = what.words();
            let folder = *what == Choice::Import;
            self.emit(json!({"t": "choose", "folder": folder, "title": title, "accept": accept}));
        }
    }

    fn chosen(&mut self, files: Vec<String>) {
        self.view("dialog", false);
        match self.choice.take() {
            Some(Choice::Import) => {
                if let Some(folder) = files.first() {
                    self.to_helper(json!({"do": "import", "url": folder}));
                }
            }
            Some(Choice::Files(_)) if files.is_empty() => {}
            Some(Choice::Files(peer)) if self.is_near(&peer) => self.send_to(&peer, &json!({"files": files})),
            Some(Choice::Files(peer)) => {
                if !peer.is_empty() {
                    self.toast("That device is no longer nearby");
                }
                self.pick(&json!({"files": files, "add": true}));
                self.emit(json!({"t": "chosen"})); // now a device: the popup went away as the dialog came
            }
            None => {}
        }
    }

    /// The command line, of this program or of a second one that hands over to it
    fn arguments(&mut self, a: &Value) {
        let (mut files, mut to, mut page, mut quiet, mut next_is_to) = (vec![], String::new(), "main", false, false);
        let mut clipboard = false;
        if let [Value::String(what), Value::String(id), files @ ..] = &rows(&a["argv"])[..] && what == "--failed" {
            return self.take_failed(id, files, s(a, "cwd"));
        }
        for arg in rows(&a["argv"]).iter().filter_map(Value::as_str) {
            match arg {
                _ if next_is_to => (to, next_is_to) = (arg.into(), false),
                "--send-to" => next_is_to = true,
                "--send" | "--" => {}
                "--send-clipboard" => clipboard = true,
                "--background" => quiet = true,
                "--popup" => page = "popup",
                "--settings" => page = "settings",
                "--quit" => return self.emit(json!({"t": "quit"})),
                _ if arg.starts_with("--") => {}
                _ => files.push(Value::from(arg)),
            }
        }
        if !files.is_empty() {
            self.pick(&json!({"files": files, "cwd": a["cwd"]}));
        }
        if clipboard {
            self.emit(json!({"t": "paste"}));
        }
        if !to.is_empty() && !clipboard {
            self.send_when_near = Some((to, self.now + NEAR_WAIT));
        }
        if !quiet || !files.is_empty() {
            self.emit(json!({"t": "window", "page": page, "token": a["token"]}));
        }
    }

    fn browse(&mut self, on: bool) {
        if on != self.browsing {
            self.browsing = on;
            self.looking_since = self.now;
            if matches!(self.up, Some(Ok(()))) {
                // Nobody asked for this in so many words, so no message if it fails
                let tag = self.next_tag;
                self.next_tag += 1;
                self.out.push(Effect::Call { tag, method: "Browse", args: json!([on]) });
            }
        }
    }

    fn helper_said(&mut self, e: Value) {
        match s(&e, "t") {
            "clip" => {
                self.clip = e;
                if !b(&self.clip, "apple") {
                    self.drop_questions();
                }
            }
            "display" => {
                match s(&e, "state") {
                    "off" if !s(&e, "error").is_empty() => {
                        self.tell("display:", &format!("The second display didn’t start: {}", s(&e, "error")), vec![])
                    }
                    "off" if s(&self.display, "state") == "on" => self.tell("display:", "The second display ended", vec![]),
                    _ => {}
                }
                self.display = e;
            }
            "copied" => {} // the paste shows it; a message for every copy would be noise
            "notice" => self.tell("clip:", s(&e, "text"), vec![]),
            "pair" => {
                self.emit(json!({"t": "pair", "name": text::plain(s(&e, "name")), "digits": s(&e, "digits")}));
                if !self.focused {
                    self.tell("pair:", &format!("{} would like to share the clipboard", text::plain(s(&e, "name"))), vec![]);
                }
            }
            "pair_end" => {
                let name = text::plain(s(&e, "name"));
                self.emit(json!({"t": "pair_end"}));
                let why = if name.is_empty() { s(&e, "why").to_string() } else { format!("Paired with {name}") };
                if !why.is_empty() {
                    self.toast(&why);
                }
            }
            "allow" => {
                let (id, mut name) = (s(&e, "id"), text::plain(s(&e, "name")));
                if name.is_empty() {
                    name = "A device".into();
                }
                self.asking.retain(|(asks, _)| asks != id);
                self.asking.push((id.into(), name.clone()));
                let what = format!("“{name}” says it is one of your Apple devices, but can’t prove it. Paste here what is copied there?");
                self.tell(&format!("allow:{id}"), &what, vec![("yes", "It’s mine"), ("no", "No")]);
            }
            "imported" if s(&e, "what").is_empty() => self.toast(&format!("Not imported: {}", s(&e, "why"))),
            "imported" => self.toast(&format!("Imported. It works for {}.", s(&e, "what"))),
            "gone" => {
                self.clip = Value::Null;
                self.drop_questions();
                self.display = json!({"state": "off"});
            }
            _ => {}
        }
    }

    // ------------------------------------------------- what is to be seen

    fn flag(&self, key: &str) -> bool {
        self.state.get(key).and_then(Value::as_bool).unwrap_or(false)
    }

    fn word(&self, key: &str) -> &str {
        self.state.get(key).and_then(Value::as_str).unwrap_or("")
    }

    /// Give out a part of what is seen, if it differs from what was given out before
    fn part(&mut self, name: &'static str, v: Value) {
        if self.shown.get(name) != Some(&v) {
            let wrapped = match &v {
                Value::Array(_) => json!({"t": "list", "name": name, "rows": v}),
                _ => json!({"t": "part", "name": name, "v": v}),
            };
            self.shown.insert(name, v);
            self.out.push(Effect::Emit(wrapped));
        }
    }

    fn show(&mut self) {
        let main = self.view_main();
        let tray = self.view_tray(&main);
        self.part("main", main);
        if self.shown.get("tray") != Some(&tray) {
            self.shown.insert("tray", tray.clone());
            if self.tray && self.role == Role::App {
                self.out.push(Effect::Tray(tray));
            }
        }
        self.part("pending", self.view_pending());
        self.part("clip", self.view_clip());
        self.part("display", self.display.clone());
        self.part("contacts", json!({"list": self.contacts}));
        self.part("peers", self.peers.iter().map(|p| self.view_peer(p)).collect());
        self.part("offers", self.offers.iter().map(view_offer).collect());
        self.part("transfers", self.transfers.iter().map(|t| self.view_transfer(t)).collect());
        self.part("trusted", self.trusted.iter().map(view_trusted).collect());
    }

    /// The switch, the choice of who may send, and one line about both
    fn view_main(&self) -> Value {
        let status = self.word("status");
        let enabled = self.flag("enabled");
        let wanted = self.hope.get("wanted").and_then(Value::as_bool)
            .or(self.state.get("wanted").and_then(Value::as_bool)).unwrap_or(enabled);
        let available = self.state.get("available").and_then(Value::as_bool).unwrap_or(true);
        let detail = text::capital(self.word("detail").trim_start_matches("AWDL did not start: "));
        let mut mode = match self.word("receive_mode") {
            "" if self.flag("discoverable") || self.flag("receiving") => "everyone".to_string(),
            "" => "off".into(),
            m => m.to_string(),
        };
        let until = self.state.get("until").and_then(Value::as_f64).unwrap_or(0.0) as i64;
        let mut timed = until > 0;
        if let Some(h) = self.hope.get("receive_mode") {
            (mode, timed) = (h[0].as_str().unwrap_or("off").into(), h[1].as_bool().unwrap_or(false));
        }
        let (page, title, line) = match &self.up {
            None => ("wait", "Connecting…", String::new()),
            Some(Err(why)) if self.not_allowed => ("refused", "AWDL needs your permission", why.clone()),
            Some(Err(why)) => ("problem", "The AWDL service isn’t running", why.clone()),
            Some(Ok(())) if !available || status == "unavailable" => ("problem", "AWDL isn’t available",
                if detail.is_empty() { "The Wi-Fi driver has no AWDL interface.".into() } else { detail }),
            Some(Ok(())) if status == "error" => ("retry", "AWDL didn’t start", if wanted { format!("{detail}\nIt will be tried again by itself.") } else { detail }),
            Some(Ok(())) if status == "starting" || (wanted && !enabled) => ("wait", "Starting…", "Setting up the Wi-Fi link takes about 20 seconds.".into()),
            Some(Ok(())) if !enabled || !wanted => ("off", "AWDL is off", "Turn it on to share with iPhones, iPads and Macs nearby.".into()),
            Some(Ok(())) => {
                let known = self.trusted.len();
                match mode.as_str() {
                    "everyone" if timed && until > 0 => ("ready", "Everyone nearby can send to you",
                        format!("Until {}, then {}", self.time(until), match self.word("lasting_mode") {
                            "contacts" => "known devices only",
                            "everyone" => "everyone",
                            _ => "nobody",
                        })),
                    "everyone" => ("ready", "Everyone nearby can send to you", "Each request asks first".into()),
                    "contacts" => ("ready", "Known devices can send to you", match known {
                        0 => "None yet: switch to Everyone, then choose Accept & Trust".into(),
                        1 => "1 known device, let in without asking".into(),
                        n => format!("{n} known devices, let in without asking"),
                    }),
                    _ => ("ready", "Nobody can send to you", "You can still send".into()),
                }
            }
        };
        let running = self.transfers.iter().filter(|t| active(t)).count();
        json!({
            "page": page, "title": title, "line": line, "on": wanted,
            // What is on can always be turned off
            "usable": matches!(self.up, Some(Ok(()))) && (available || wanted),
            "mode": mode, "timed": timed,
            "name": self.hope.get("name").and_then(Value::as_str).unwrap_or(self.word("name")),
            "helper": self.helper, "running": running, "requests": self.offers.len(),
            "finished": self.transfers.len() - running,
        })
    }

    fn time(&self, unix: i64) -> String {
        let (h, m) = crate::clock::local(unix);
        if self.clock12 {
            format!("{}:{m:02} {}", (h + 11) % 12 + 1, if h < 12 { "AM" } else { "PM" })
        } else {
            format!("{h:02}:{m:02}")
        }
    }

    fn view_pending(&self) -> Value {
        let Some(p) = &self.pending else { return json!({"count": 0}) };
        if p.files.is_empty() {
            let link = is_link(&p.text);
            let short: String = text::plain(&p.text.chars().take(400).collect::<String>()).chars().take(120).collect();
            return json!({"count": 1, "title": if p.title != "Clipboard" { p.title.clone() } else if link { "Link".into() } else { "Text".into() },
                          "line": short, "kind": if link { "link" } else { "text" }, "pictures": []});
        }
        let names = p.names();
        let pictures: Vec<Value> = p.files.iter().zip(&names).filter(|(_, n)| text::file_kind(n) == "photo").take(3)
            .map(|(f, _)| crate::paths::to_url(f).into()).collect();
        let bytes: u64 = p.files.iter().filter_map(|f| f.metadata().ok()).filter(|m| m.is_file()).map(|m| m.len()).sum();
        let kind = match &p.files[..] {
            [one] if one.is_dir() => "folder",
            _ => text::file_kind(&names[0]),
        };
        let mut line = if names.len() > 1 { names.iter().take(4).map(|n| text::plain(n)).collect::<Vec<_>>().join(", ") } else { String::new() };
        if bytes > 0 {
            line = if line.is_empty() { text::size(bytes) } else { format!("{} · {line}", text::size(bytes)) };
        }
        json!({"count": names.len(), "title": text::describe_names(&names, 0), "line": line, "kind": kind, "pictures": pictures})
    }

    fn view_clip(&self) -> Value {
        if self.clip.is_null() {
            return json!({"there": false});
        }
        let c = &self.clip;
        let paired: Vec<Value> = rows(&c["paired"]).iter().map(|d| {
            let line = if !b(c, "on") { "Off" } else if b(d, "online") { "Connected" } else { "Not in reach" };
            json!({"id": d["id"], "name": text::plain(s(d, "name")), "line": line, "online": b(d, "online") && b(c, "on")})
        }).collect();
        let asking: Vec<Value> = self.asking.iter().map(|(id, name)| json!({"id": id, "name": name})).collect();
        json!({"there": true, "on": b(c, "on"), "line": s(c, "status"), "apple": b(c, "apple"), "paired": paired, "asking": asking})
    }

    fn view_peer(&self, p: &Value) -> Value {
        let mut row = json!({
            "key": s(p, "id"),
            // Until it has said its name there is only a made-up word
            "name": match text::plain(s(p, "name")) { n if n.is_empty() || !b(p, "resolved") => "Apple device".into(), n => n },
            "kind": s(p, "kind"), "line": "", "tone": "", "hint": "", "out": -1.0, "in": -1.0,
            "ready": b(p, "resolved") && p["takes_files"].as_bool().unwrap_or(true),
        });
        let mut news: Option<(&Value, f64)> = None;
        let mut lines = vec![];
        for t in self.transfers.iter().filter(|t| is_with(t, p)) {
            let out = s(t, "direction") == "out";
            let side = if out { "out" } else { "in" };
            if let Some(at) = self.ended.get(s(t, "id")) {
                if news.is_none_or(|(_, a)| *at > a) {
                    news = Some((t, *at));
                }
            }
            if !active(t) || row[side].as_f64() != Some(-1.0) {
                continue;
            }
            let (done, total) = (n(t, "done"), n(t, "total"));
            let part = if total > 0 { (done as f64 / total as f64).min(1.0) } else { 0.0 };
            row[side] = part.into();
            lines.push(match s(t, "state") {
                "waiting" if out => "Waiting…".to_string(),
                _ if total > 0 => format!("{} {}%", if out { "Sending" } else { "Receiving" }, (part * 100.0).floor()),
                _ if out => "Sending…".into(),
                _ => "Receiving…".into(),
            });
        }
        if lines.len() == 2 {
            let short = |side: &str| (row[side].as_f64().unwrap_or(0.0) * 100.0).floor();
            row["line"] = format!("↑ {}%  ↓ {}%", short("out"), short("in")).into();
        } else if let Some(line) = lines.pop() {
            row["line"] = line.into();
        } else if let Some((t, _)) = news {
            let (line, tone) = match (s(t, "state"), s(t, "direction")) {
                ("done", "in") => ("Received", "good"),
                ("done", _) => ("Sent", "good"),
                ("declined", _) => ("Declined", "bad"),
                ("cancelled", _) => ("Cancelled", ""),
                _ => ("Failed", "bad"),
            };
            row["line"] = line.into();
            row["tone"] = tone.into();
        } else if b(p, "silent") {
            row["line"] = "Doesn’t answer".into();
            row["hint"] = "Unlock it, and let it receive from Everyone".into();
        } else if !b(p, "resolved") {
            row["line"] = "Connecting…".into();
        } else if p["takes_files"] == false {
            row["line"] = "Not receiving now".into();
        } else {
            let model = text::model_name(s(p, "model"), s(p, "kind"));
            // "Anna's iPhone" needs no "iPhone" below it
            if !row["name"].as_str().unwrap_or("").to_lowercase().contains(&model.to_lowercase()) {
                row["line"] = model.into();
            }
        }
        row
    }

    fn view_transfer(&self, t: &Value) -> Value {
        let id = s(t, "id");
        let (state, incoming) = (s(t, "state"), s(t, "direction") == "in");
        let (done, total) = (n(t, "done"), n(t, "total"));
        let who = text::plain(s(t, "peer"));
        let speed = self.meters.get(id).map_or(String::new(), |m| m.text(total));
        let speed = if speed.is_empty() { speed } else { format!(" · {speed}") };
        let (line, tone) = match state {
            "waiting" if incoming => (format!("From {who}"), "busy"),
            "waiting" => (format!("Waiting for {who} to accept"), "busy"),
            "sending" | "receiving" if total > 0 && done > 0 => (format!("{}{speed}", text::part_of(done, total)), "busy"),
            "receiving" if done > 0 => (format!("{}{speed}", text::size(done)), "busy"),
            "sending" => (format!("Sending to {who}"), "busy"),
            "receiving" => (format!("Receiving from {who}"), "busy"),
            "done" => {
                let bytes = total.max(done);
                let size = if bytes > 0 { format!(" · {}", text::size(bytes)) } else { String::new() };
                (format!("{} {who}{size}", if incoming { "From" } else { "Sent to" }), "good")
            }
            "declined" => (format!("{who} declined"), "bad"),
            "cancelled" => ("Cancelled".into(), ""),
            _ => (match s(t, "error") { "" => "Failed".into(), e => text::error(e) }, "bad"),
        };
        let paths = rows(&t["paths"]);
        let saved = incoming && state == "done" && !paths.is_empty();
        let first = paths.first().and_then(Value::as_str).unwrap_or("").to_string();
        let name = match rows(&t["files"]).first() {
            Some(f) if first.is_empty() => f.as_str().unwrap_or("").to_string(),
            _ => first.clone(),
        };
        let picture = if saved && text::file_kind(&first) == "photo" { crate::paths::to_url(first.as_ref()) } else { String::new() };
        json!({
            "key": id, "title": transfer_what(t), "line": line, "tone": tone, "incoming": incoming, "active": active(t),
            "part": if total > 0 { (done as f64 / total as f64).min(1.0) } else { -1.0 },
            "kind": text::file_kind(&name), "picture": picture, "saved": saved,
            "again": self.sent.contains_key(id) && !active(t),
        })
    }

    // ------------------------------------------------------ the panel icon

    fn view_tray(&self, main: &Value) -> Value {
        let (page, mode, on) = (s(main, "page"), s(main, "mode"), b(main, "on"));
        let ready = page == "ready";
        let moving = |dir: &str| self.transfers.iter().any(|t| active(t) && s(t, "direction") == dir);
        let (icon, tip) = if !self.offers.is_empty() {
            let n = self.offers.len();
            ("attention", if n == 1 { "1 request is waiting".to_string() } else { format!("{n} requests are waiting") })
        } else if !ready {
            ("off", s(main, "title").to_string())
        } else if moving("in") || moving("out") {
            ("busy", match (moving("in"), moving("out")) {
                (true, true) => "Sending and receiving",
                (true, false) => "Receiving",
                _ => "Sending",
            }.to_string())
        } else {
            (match mode { "everyone" => "everyone", "contacts" => "known", _ => "on" }, s(main, "title").to_string())
        };
        let item = |id: &str, label: &str| json!({"id": id, "label": label});
        let check = |id: &str, label: &str, on: bool, enabled: bool| json!({"id": id, "label": label, "check": on, "enabled": enabled});
        let line = json!({"id": ""});
        let timed = b(main, "timed");
        let mut menu = vec![
            item("window", "Open AWDL"),
            line.clone(),
            check(if on { "power:off" } else { "power:on" }, "AWDL", on, b(main, "usable")),
            check("mode:off", "Nobody can send to me", mode == "off", ready),
            check("mode:contacts", "Known devices can send to me", mode == "contacts", ready),
            check("mode:everyone:600", "Everyone, for 10 minutes", mode == "everyone" && timed, ready),
            check("mode:everyone", "Everyone", mode == "everyone" && !timed, ready),
        ];
        for o in self.offers.iter().take(4) {
            let id = s(o, "id");
            menu.push(line.clone());
            menu.push(json!({"id": format!("about:{id}"), "label": format!("{}: {}", sender_of(o), offer_what(o)), "enabled": false}));
            menu.push(item(&format!("accept:{id}"), "Accept"));
            menu.push(item(&format!("decline:{id}"), "Decline"));
        }
        menu.push(line);
        menu.push(item("settings", "Settings"));
        menu.push(item("quit", "Quit"));
        json!({"icon": icon, "tip": tip, "menu": menu})
    }

    fn tray_clicked(&mut self, item: &str) {
        let (what, rest) = item.split_once(':').unwrap_or((item, ""));
        match what {
            "activate" => {
                let xy: Vec<i64> = rest.split(':').filter_map(|v| v.parse().ok()).collect();
                self.emit(json!({"t": "window", "page": "popup", "x": xy.first(), "y": xy.get(1), "token": rest.split(':').nth(2)}));
            }
            "window" => self.emit(json!({"t": "window", "page": "main", "token": rest})),
            "settings" => self.emit(json!({"t": "window", "page": "settings", "token": rest})),
            "power" => self.ui("power", &json!({"on": rest == "on"})),
            "mode" => {
                let (mode, seconds) = rest.split_once(':').unwrap_or((rest, "0"));
                self.ui("mode", &json!({"mode": mode, "seconds": seconds.parse::<u64>().unwrap_or(0)}));
            }
            "accept" => self.answer(rest, true, false),
            "decline" => self.answer(rest, false, false),
            "quit" => self.emit(json!({"t": "quit"})),
            _ => {}
        }
    }
}

fn sender_of(o: &Value) -> String {
    match text::plain(s(o, "sender")) {
        n if n.is_empty() => "Someone nearby".into(),
        n => n,
    }
}

/// How many files there are. The list of a request with very many has only some of them.
fn count(v: &Value) -> usize {
    usize::try_from(n(v, "count")).unwrap_or(0)
}

fn offer_what(o: &Value) -> String {
    text::describe_files(&rows(&o["files"]), count(o))
}

fn transfer_what(t: &Value) -> String {
    // As saved ("photo (1).jpg") if it is here already
    let saved = rows(&t["paths"]);
    if s(t, "direction") == "in" && !saved.is_empty() {
        let names: Vec<String> = saved.iter().filter_map(Value::as_str).map(|p| p.rsplit(['/', '\\']).next().unwrap_or(p).to_string()).collect();
        return text::describe_names(&names, 0);
    }
    let names: Vec<String> = rows(&t["files"]).iter().filter_map(Value::as_str).map(String::from).collect();
    text::describe_names(&names, count(t))
}

fn view_offer(o: &Value) -> Value {
    let files = rows(&o["files"]);
    let names: Vec<String> = files.iter().take(5).map(|f| text::plain(s(f, "name"))).filter(|n| !n.is_empty()).collect();
    let mut line = names.join(", ");
    let all = count(o).max(files.len());
    if all > names.len() && !names.is_empty() {
        line += &format!(" and {} more", all - names.len());
    }
    if n(o, "total") > 0 {
        line = format!("{}{}{line}", text::size(n(o, "total")), if line.is_empty() { "" } else { " · " });
    }
    // The preview is a picture from outside: the interface takes only the two kinds it knows
    let icon = s(o, "icon");
    let picture = if icon.starts_with("/9j/") {
        format!("data:image/jpeg;base64,{icon}")
    } else if icon.starts_with("iVBOR") {
        format!("data:image/png;base64,{icon}")
    } else {
        String::new()
    };
    json!({
        "key": s(o, "id"), "sender": sender_of(o), "what": format!("Would like to share {}", offer_what(o)),
        "line": line, "kind": s(o, "kind"), "picture": picture, "trusted": b(o, "trusted"),
        "fileKind": names.first().map_or("file", |n| text::file_kind(n)),
        // It can be the same phone, which changes its ID at times, or somebody who took the name
        "note": if b(o, "new_id") { "Has the name of a device you know, but is not recognized yet" } else { "" },
    })
}

fn view_trusted(d: &Value) -> Value {
    let name = match text::plain(s(d, "name")) { n if n.is_empty() => "Known device".into(), n => n };
    let kind = match s(d, "model").to_ascii_lowercase() {
        m if m.starts_with("iphone") => "phone",
        m if m.starts_with("ipad") => "tablet",
        m if m.contains("book") => "laptop",
        m if m.contains("mac") => "desktop",
        _ => "computer",
    };
    json!({"key": s(d, "id"), "name": name, "kind": kind,
           "line": if d["auto_accept"] == false { "Asks each time" } else { "Let in without asking" }})
}
