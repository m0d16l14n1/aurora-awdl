// SPDX-License-Identifier: GPL-2.0-only
//! The service around the engine: what is kept over a restart, whose Downloads files go to, and the calls of
//! docs/ipc.md, whichever way they come: over D-Bus (bus.rs) or through a pipe (pipe.rs).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::archive::Bundle;
use crate::engine::{Engine, Options, Tell};
use crate::link::Link;
use crate::mover::Moved;
use crate::upload::PART_PREFIX;
use crate::user::User;
use crate::util::{Lock, token_hex};
use crate::{Error, Result};

/// Looking for devices goes on for so long after the last one who wanted to: the panel looks through one short
/// process after another, and starting over each time would mean new Bluetooth adverts every second.
const LINGER: Duration = Duration::from_secs(4);
/// Files that could not be saved are tried again that often: the disk was full, or not there
const AGAIN: Duration = Duration::from_secs(60);
/// If they were copied for nothing it takes twice as long every time, up to this: a disk that takes no file so big, or
/// not that name, would be written to all day long
const AT_LAST: Duration = Duration::from_secs(24 * 3600);

pub struct Service {
    pub engine: Arc<Engine>,
    dir: PathBuf,
    kept: Arc<Mutex<Kept>>,
    boxes: Arc<Boxes>,
    /// Somebody else may want to know that a transfer has begun or ended
    pokes: Mutex<Option<Receiver<()>>>,
}

#[derive(Default)]
struct Kept {
    /// Whose Downloads files go to: the user who let others send, or who took them
    owner: Option<User>,
    /// Set by the user; else we follow the name of the computer
    name: Option<String>,
}

/// Looks for devices until it is dropped, and a little longer
pub struct Browsing(Option<Arc<Engine>>);

impl Browsing {
    /// Whoever wanted it says that it is enough
    pub fn stop(mut self) {
        if let Some(engine) = self.0.take() {
            engine.browse(false);
        }
    }
}

impl Drop for Browsing {
    fn drop(&mut self) {
        let Some(engine) = self.0.take() else { return };
        let later = engine.clone();
        let started = std::thread::Builder::new().name("awdl-linger".into()).spawn(move || {
            std::thread::sleep(LINGER);
            later.browse(false);
        });
        if started.is_err() {
            engine.browse(false);
        }
    }
}

impl Service {
    /// `dir` is ours alone. The options say the rest; where files are kept in there is set here.
    pub fn new(link: Link, options: Options, dir: &Path, tell: Tell) -> Result<Service> {
        Service::with(link, options, dir, tell, User::take)
    }

    fn with(link: Link, mut options: Options, dir: &Path, tell: Tell, take: fn(&User, &Path) -> Moved) -> Result<Service> {
        fs::create_dir_all(dir)?;
        let incoming = dir.join("incoming");
        fs::create_dir_all(&incoming)?;
        // Whoever gets files goes through here to his box, and sees no other
        #[cfg(unix)]
        fs::set_permissions(&incoming, std::os::unix::fs::PermissionsExt::from_mode(0o711))?;
        let _ = fs::remove_dir_all(dir.join("outgoing")); // of a version that made copies

        let kept: Arc<Mutex<Kept>> = Arc::default();
        let boxes = Arc::new(Boxes { incoming: incoming.clone(), kept: kept.clone(), known: Mutex::default(), turn: Mutex::default(), take });
        let (saving, looking) = (boxes.clone(), boxes.clone());
        options.deliver = Some(Arc::new(move |transfer, files| saving.deliver(transfer, files)));
        options.room = Some(Arc::new(move || looking.room()));
        options.staging = incoming;
        options.certificate = Some(dir.join("tls"));
        options.known = Some(dir.join("trusted.json"));
        let (poke, pokes): (SyncSender<()>, _) = mpsc::sync_channel(1);
        let engine = Engine::new(link, options, Box::new(move |signal, args| {
            if signal == "TransferChanged" {
                let _ = poke.try_send(()); // full: it will look anyway
            }
            tell(signal, args);
        }))?;
        Ok(Service { engine, dir: dir.into(), kept, boxes, pokes: Mutex::new(Some(pokes)) })
    }

    /// Bring back what was set before. Not before others can reach us: until then we may be one too many.
    pub fn begin(&self) {
        let saved: Value = fs::read(self.state_file()).ok().and_then(|data| serde_json::from_slice(&data).ok()).unwrap_or_default();
        {
            let mut kept = self.kept.hold();
            kept.name = saved["name"].as_str().and_then(|name| self.engine.set_name(name).ok());
            kept.owner = User::from_json(&saved["owner"]);
        }
        self.boxes.collect(); // before more can come
        if let Some(mode) = saved["receive_mode"].as_str().filter(|m| *m != "off")
            && let Err(e) = self.engine.set_receive_mode(mode, 0)
        {
            log::warn!("{}: {e}", self.state_file().display());
        }
        if saved["enabled"] == true {
            self.engine.set_enabled(true);
        }
        self.boxes.save_the_rest(&self.engine);
        let (boxes, engine) = (self.boxes.clone(), Arc::downgrade(&self.engine));
        let again = std::thread::Builder::new().name("awdl-save-again".into()).spawn(move || loop {
            std::thread::sleep(AGAIN);
            let Some(engine) = engine.upgrade() else { return };
            boxes.save_the_rest(&engine);
        });
        if let Err(e) = again {
            log::warn!("What cannot be saved is not tried again before the next start: {e}");
        }
    }

    fn state_file(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    /// Keep what the switches are at.
    fn keep(&self) {
        let kept = self.kept.hold(); // to the end: two at once must not mix
        let state = self.engine.state();
        let data = json!({
            "enabled": state["wanted"], // not "off" because it did not work at the moment
            "receive_mode": state["lasting_mode"], // not "everyone" because of a time limit
            "owner": kept.owner.as_ref().map(User::to_json), "name": kept.name,
        });
        let new = self.dir.join("state.json.tmp");
        if let Err(e) = fs::write(&new, data.to_string()).and_then(|()| fs::rename(&new, self.state_file())) {
            log::warn!("The settings are not kept: {}: {e}", self.state_file().display());
        }
    }

    /// The system itself has no Downloads: if it calls, files go where they went before.
    fn own(&self, who: Option<&User>) {
        if let Some(who) = who {
            self.kept.hold().owner = Some(who.clone());
        }
    }

    pub fn browse(&self) -> Browsing {
        self.engine.browse(true);
        Browsing(Some(self.engine.clone()))
    }

    /// Runs as long as the service does: no automatic sleep in the middle of a transfer, which ends when Wi-Fi
    /// does. What `hold` returns keeps the computer awake until it is dropped.
    pub fn stay_awake<T>(&self, hold: impl Fn() -> Option<T>) {
        let Some(pokes) = self.pokes.hold().take() else { return };
        let mut held = None;
        for () in pokes {
            match (self.engine.busy(), &held) {
                (true, None) => held = Some(hold()), // None in it: there is nobody to ask, and we don't again for this one
                (false, Some(_)) => held = None,
                _ => {}
            }
        }
    }

    /// Do what a call asks for; `then` gets the answer. `who` is None for the system itself.
    ///
    /// If a call only asks how things are, nothing is told between the moment of the answer and the end of `then`:
    /// whoever passes on answers and signals in that order never ends with something old.
    pub fn call(&self, who: Option<&User>, method: &str, args: &[Value], then: impl FnOnce(Result<Value>)) {
        match part(method) {
            Some(part) => self.engine.all(|mut all| then(Ok(all[part].take()))),
            None => then(self.act(who, method, &Args(args))),
        }
    }

    fn act(&self, who: Option<&User>, method: &str, args: &Args) -> Result<Value> {
        let engine = &self.engine;
        Ok(match method {
            "SetEnabled" => {
                engine.set_enabled(args.yes(0)?);
                self.keep();
                Value::Null
            }
            "SetReceiveMode" => {
                let (mode, seconds) = (args.text(0)?, args.number(1)?);
                engine.set_receive_mode(mode, u32::try_from(seconds).unwrap_or(0))?;
                if mode != "off" {
                    self.own(who);
                }
                self.keep();
                Value::Null
            }
            "SetReceiving" => {
                let seconds = args.number(0)?;
                engine.set_receiving(seconds)?;
                if seconds >= 0 {
                    self.own(who);
                }
                self.keep();
                Value::Null
            }
            "SetName" => {
                let name = engine.set_name(args.text(0)?)?;
                self.kept.hold().name = Some(name.clone());
                self.keep();
                name.into()
            }
            "Answer" | "AnswerAndTrust" => {
                let (offer, accept) = (args.text(0)?, args.yes(1)?);
                let trust = method == "AnswerAndTrust" && args.yes(2)?;
                if accept {
                    self.own(who); // before the files can come
                    self.keep();
                }
                engine.answer(offer, accept, trust).into()
            }
            "TrustDevice" => engine.trust(&crate::trust::Trust {
                name: args.text(0)?, model: args.text(1)?, sender_id: args.text(2)?, auto_accept: args.yes(3)?, ..Default::default()
            }),
            "UntrustDevice" => engine.untrust(args.text(0)?).into(),
            "SetContacts" => engine.set_contacts(&args.texts(0)?).into(),
            "SendText" => engine.send_text(args.text(0)?, args.text(1)?, args.text(2)?)?.into(),
            "Cancel" => engine.cancel(args.text(0)?).into(),
            "ClearFinished" => {
                engine.clear_finished();
                Value::Null
            }
            _ => return Err(Error::bad(format!("There is no call {method}"))),
        })
    }

    pub fn send(&self, to: &str, files: Bundle) -> Result<Value> {
        self.engine.send(to, files).map(Value::from)
    }
}

/// The part of `Engine::all` that a call asks for
fn part(method: &str) -> Option<&'static str> {
    Some(match method {
        "GetState" => "state",
        "GetPeers" => "peers",
        "GetOffers" => "offers",
        "GetTrusted" => "trusted",
        "GetContacts" => "contacts",
        "GetTransfers" => "transfers",
        _ => return None,
    })
}

struct Args<'a>(&'a [Value]);

impl Args<'_> {
    fn get<'a, T>(&'a self, i: usize, what: &str, read: impl FnOnce(&'a Value) -> Option<T>) -> Result<T> {
        self.0.get(i).and_then(read).ok_or_else(|| Error::bad(format!("Argument {} has to be {what}", i + 1)))
    }

    fn text(&self, i: usize) -> Result<&str> {
        self.get(i, "text", Value::as_str)
    }

    fn yes(&self, i: usize) -> Result<bool> {
        self.get(i, "true or false", Value::as_bool)
    }

    fn number(&self, i: usize) -> Result<i32> {
        self.get(i, "a number", |v| v.as_i64()?.try_into().ok())
    }

    fn texts(&self, i: usize) -> Result<Vec<&str>> {
        self.get(i, "a list of texts", |v| v.as_array()?.iter().map(Value::as_str).collect())
    }
}

/// What came in, on its way to somebody's Downloads: the files of each transfer are in a folder of their own, a
/// box. One that could not be saved is kept and tried again.
struct Boxes {
    incoming: PathBuf,
    kept: Arc<Mutex<Kept>>,
    known: Mutex<HashMap<PathBuf, Known>>,
    /// Those that are tried again go one by one: each may fit alone, and all together fill the disk
    turn: Mutex<()>,
    /// `User::take`, except in tests
    take: fn(&User, &Path) -> Moved,
}

#[derive(Default)]
struct Known {
    /// Empty if there is none yet
    transfer: String,
    /// It is being saved at this moment
    busy: bool,
    /// Copied for nothing: not again before then, and how long that was
    wait: Option<(Instant, Duration)>,
}

/// A box that nobody else takes until this is dropped
struct Taking {
    boxes: Arc<Boxes>,
    at: PathBuf,
    owner: User,
}

impl Taking {
    fn save(self) -> Moved {
        let mut moved = (self.boxes.take)(&self.owner, &self.at);
        if moved.in_vain && let Some(this) = self.boxes.known.hold().get_mut(&self.at) {
            let long = this.wait.map_or(AGAIN, |(_, before)| before * 2).min(AT_LAST);
            this.wait = Some((Instant::now() + long, long));
        }
        if let Some(e) = &mut moved.error {
            *e = format!("{e} (what is left is in {}, and is tried again later)", self.at.display());
        }
        moved
    }
}

impl Drop for Taking {
    fn drop(&mut self) {
        let mut known = self.boxes.known.hold();
        if !self.at.exists() {
            known.remove(&self.at);
        } else if let Some(this) = known.get_mut(&self.at) {
            this.busy = false;
        }
    }
}

impl Boxes {
    fn owner(&self) -> Option<User> {
        self.kept.hold().owner.clone()
    }

    fn room(&self) -> Option<u64> {
        self.owner()?.room(&self.incoming).unwrap_or_else(|e| {
            log::warn!("How much room there is for files is not known: {e}");
            None
        })
    }

    fn deliver(self: &Arc<Self>, transfer: &str, files: &[PathBuf]) -> Moved {
        let Some(owner) = self.owner() else { return files.to_vec().into() }; // nobody at a desktop: they stay
        let taking = {
            let mut known = self.known.hold(); // before anybody else sees the box
            match boxed(&self.incoming, transfer, files) {
                Ok(at) => {
                    known.insert(at.clone(), Known { transfer: transfer.into(), busy: true, wait: None });
                    Taking { boxes: self.clone(), at, owner }
                }
                Err(e) => return Moved::failed(e),
            }
        };
        taking.save()
    }

    /// We were stopped before these had a box, or there was nobody to give them to.
    fn collect(&self) {
        if self.owner().is_none() {
            return;
        }
        let boxes = boxes(&self.incoming);
        let loose = |path: &PathBuf| !boxes.contains(path) && !path.file_name().is_some_and(|n| n.to_string_lossy().starts_with(PART_PREFIX));
        let files: Vec<PathBuf> = fs::read_dir(&self.incoming).into_iter().flatten().flatten().map(|e| e.path()).filter(loose).collect();
        if !files.is_empty() && let Err(e) = boxed(&self.incoming, "t0", &files) {
            log::warn!("Files that were received before cannot be saved: {e}");
        }
    }

    /// Save what is still here, from before we were stopped or because it did not work.
    fn save_the_rest(self: &Arc<Self>, engine: &Engine) {
        let Some(owner) = self.owner() else { return };
        for at in boxes(&self.incoming) {
            let of = {
                let mut known = self.known.hold();
                let this = known.entry(at.clone()).or_default();
                if this.wait.is_some_and(|(until, _)| Instant::now() < until) || std::mem::replace(&mut this.busy, true) {
                    continue;
                }
                this.transfer.clone()
            };
            let taking = Taking { boxes: self.clone(), at: at.clone(), owner: owner.clone() };
            // Not before it is ours: it may just have been saved, and is empty or gone then
            let mut files: Vec<String> = fs::read_dir(&at).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into()).collect();
            files.sort();
            if of.is_empty() && files.is_empty() {
                let _ = fs::remove_dir(&at);
                continue;
            }
            if of.is_empty() {
                log::info!("Received before we were stopped, saved now: {}", at.display());
            }
            let id = engine.recover(Some(&*of).filter(|of| !of.is_empty()), files, move || {
                let boxes = taking.boxes.clone();
                let _turn = boxes.turn.hold();
                taking.save()
            });
            if let Some(this) = self.known.hold().get_mut(&at) {
                this.transfer = id;
            }
        }
    }
}

/// A new folder with these files of a transfer in it. Its name is new every time: one that could not be saved
/// stays, also over a restart.
fn boxed(incoming: &Path, transfer: &str, files: &[PathBuf]) -> Result<PathBuf> {
    let to = incoming.join(format!("{transfer}-{}", token_hex(4)));
    fs::create_dir(&to)?;
    #[cfg(unix)]
    fs::set_permissions(&to, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    let base = incoming.canonicalize()?;
    let mut tops: Vec<PathBuf> = files.iter().filter_map(|f| f.canonicalize().ok()?.strip_prefix(&base).ok()?.iter().next().map(PathBuf::from)).collect();
    tops.sort();
    tops.dedup();
    for top in tops {
        fs::rename(base.join(&top), to.join(&top))?;
    }
    Ok(to)
}

/// Those that are still there, the oldest first: the disk was full, or we were stopped in the middle of it.
fn boxes(incoming: &Path) -> Vec<PathBuf> {
    let ours = |name: &str| name.strip_prefix('t').and_then(|n| n.split_once('-')).is_some_and(|(n, rest)| {
        !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())
            && rest.len() == 8 && rest.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
    });
    let mut found: Vec<_> = fs::read_dir(incoming).into_iter().flatten().flatten()
        .filter(|e| ours(&e.file_name().to_string_lossy()) && e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| (e.metadata().and_then(|m| m.modified()).ok(), e.path())).collect();
    found.sort();
    found.into_iter().map(|(_, path)| path).collect()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::util::TempDir;

    #[test]
    fn boxes_for_what_came() {
        let dir = TempDir::new();
        let at = |name: &str| dir.path().join(name);
        fs::create_dir_all(at("Trip/day 1")).unwrap();
        for name in ["Trip/day 1/a", "Trip/b", "c", "of another transfer"] {
            fs::write(at(name), name).unwrap();
        }
        let first = boxed(dir.path(), "t1", &[at("Trip/day 1/a"), at("Trip/b"), at("c"), "/etc/passwd".into()]).unwrap();
        assert_eq!(fs::read_to_string(first.join("Trip/day 1/a")).unwrap(), "Trip/day 1/a");
        assert!(first.join("Trip/b").exists() && first.join("c").exists() && at("of another transfer").exists());
        assert!(!at("c").exists() && !at("Trip").exists());
        assert_eq!(fs::read_dir(&first).unwrap().count(), 2);

        let second = boxed(dir.path(), "t1", &[]).unwrap(); // after a restart the numbers begin again
        for name in ["t2-short", "t-abcdefgh", "tx-abcdefgh", "o1-abcdefgh"] {
            fs::create_dir(at(name)).unwrap();
        }
        fs::write(at("t3-abcdefgh"), "a file").unwrap();
        let mut found = boxes(dir.path());
        found.sort();
        let mut want = [first, second];
        want.sort();
        assert_eq!(found, want);
        assert_eq!(boxes(&at("nowhere")), [PathBuf::new(); 0]);
    }

    #[cfg(unix)]
    fn somebody() -> Value {
        json!(1000)
    }

    #[cfg(windows)]
    fn somebody() -> Value {
        json!("S-1-5-21-1-2-3-1001")
    }

    /// One that has run before, and was used by `somebody`. Files go to "Downloads" in its folder, if that is there.
    fn service(dir: &Path) -> Service {
        service_with(dir, |_, from| {
            let to = from.ancestors().nth(2).unwrap().join("Downloads");
            if !to.exists() {
                return Moved::failed("there is no Downloads");
            }
            let moved = crate::mover::move_all(from, &to);
            fs::remove_dir(from).unwrap();
            moved
        })
    }

    fn service_with(dir: &Path, take: fn(&User, &Path) -> Moved) -> Service {
        fs::create_dir_all(dir.join("incoming")).unwrap();
        fs::write(dir.join("state.json"), json!({"owner": somebody()}).to_string()).unwrap();
        let options = Options {
            name: "PC".into(), model: "PC".into(), port: 0, quic: false, quic_port: 0, quiet_start: Duration::ZERO, bluetooth: None, neighbors: false,
            staging: PathBuf::new(), certificate: None, known: None, deliver: None, room: None, times: Default::default(),
        };
        Service::with(Link::new("no-such-one"), options, dir, Box::new(|_, _| {}), take).unwrap()
    }

    #[track_caller]
    fn ended(service: &Service, state: &str) -> Value {
        for _ in 0..1000 {
            let all = service.engine.transfers();
            if let [one] = &all[..] && one["state"] == state && service.boxes.known.hold().values().all(|k| !k.busy) {
                return one.clone();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("no transfer that is {state}: {:?}", service.engine.transfers());
    }

    #[test]
    fn what_could_not_be_saved_is_tried_again() {
        let dir = TempDir::new();
        let at = |name: &str| dir.path().join(name);
        fs::create_dir_all(at("incoming/t7-0123abcd")).unwrap();
        fs::write(at("incoming/t7-0123abcd/a"), "a").unwrap();
        let service = service(dir.path());
        service.begin();
        let t = ended(&service, "failed");
        let error = t["error"].as_str().unwrap();
        assert!(error.contains("there is no Downloads") && error.contains(at("incoming").to_str().unwrap()), "{error}");
        service.boxes.save_the_rest(&service.engine);
        assert_eq!(ended(&service, "failed"), t);
        fs::create_dir(at("Downloads")).unwrap();
        service.boxes.save_the_rest(&service.engine);
        let now = ended(&service, "done");
        assert_eq!((&now["id"], &now["error"]), (&t["id"], &"".into()));
        assert_eq!(fs::read_to_string(at("Downloads/a")).unwrap(), "a");
        assert!(boxes(&at("incoming")).is_empty() && service.boxes.known.hold().is_empty());
        service.engine.shutdown();
    }

    #[test]
    fn a_box_is_saved_once() {
        let dir = TempDir::new();
        let service = service(dir.path());
        service.begin();
        fs::write(dir.path().join("incoming/a"), "a").unwrap();
        let moved = service.boxes.deliver("t1", &[dir.path().join("incoming/a")]);
        assert!(moved.files.is_empty() && moved.error.is_some());
        let [at] = &boxes(&dir.path().join("incoming"))[..] else { panic!("one box") };
        service.boxes.known.hold().get_mut(at).unwrap().busy = true;
        fs::create_dir(dir.path().join("Downloads")).unwrap();
        service.boxes.save_the_rest(&service.engine);
        assert!(at.join("a").exists()); // somebody else has it
        service.engine.shutdown();
    }

    #[test]
    fn what_is_copied_for_nothing_waits_longer() {
        static TRIES: AtomicUsize = AtomicUsize::new(0);
        let dir = TempDir::new();
        fs::create_dir_all(dir.path().join("incoming/t1-0123abcd")).unwrap();
        fs::write(dir.path().join("incoming/t1-0123abcd/a"), "a").unwrap();
        let service = service_with(dir.path(), |_, _| {
            TRIES.fetch_add(1, Ordering::Relaxed);
            Moved { in_vain: true, ..Moved::failed("the disk takes no file of this size") }
        });
        service.begin();
        for tries in 1..=15 {
            ended(&service, "failed");
            assert_eq!(TRIES.load(Ordering::Relaxed), tries);
            service.boxes.save_the_rest(&service.engine); // much too early
            ended(&service, "failed");
            assert_eq!(TRIES.load(Ordering::Relaxed), tries);
            let mut known = service.boxes.known.hold();
            let this = known.values_mut().next().unwrap();
            let long = this.wait.unwrap().1;
            assert_eq!(long, (AGAIN * (1 << (tries - 1))).min(AT_LAST));
            this.wait = Some((Instant::now(), long)); // the time is over
            drop(known);
            service.boxes.save_the_rest(&service.engine);
        }
        service.engine.shutdown();
    }

    #[test]
    fn one_after_the_other() {
        static NOW: AtomicUsize = AtomicUsize::new(0);
        let dir = TempDir::new();
        for i in 0..5 {
            fs::create_dir_all(dir.path().join(format!("incoming/t{i}-0123abcd"))).unwrap();
            fs::write(dir.path().join(format!("incoming/t{i}-0123abcd/a")), "a").unwrap();
        }
        let service = service_with(dir.path(), |_, from| {
            let others = NOW.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(20));
            NOW.fetch_sub(1, Ordering::Relaxed);
            fs::remove_dir_all(from).unwrap();
            if others == 0 { vec![from.join("a")].into() } else { Moved::failed("two at once") }
        });
        service.begin();
        for _ in 0..500 {
            if service.boxes.known.hold().is_empty() && !service.engine.busy() { break }
            std::thread::sleep(Duration::from_millis(10));
        }
        let states: Vec<Value> = service.engine.transfers().iter().map(|t| t["state"].clone()).collect();
        assert_eq!(states, vec!["done"; 5]);
        service.engine.shutdown();
    }

    #[test]
    fn a_box_that_is_saved_meanwhile_is_no_other_transfer() {
        let dir = TempDir::new();
        fs::create_dir_all(dir.path().join("Downloads")).unwrap();
        let service = Arc::new(service(dir.path()));
        service.begin();
        let end = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let looking = std::thread::spawn({
            let (service, end) = (service.clone(), end.clone());
            move || while !end.load(Ordering::Relaxed) { service.boxes.save_the_rest(&service.engine) }
        });
        for i in 0..2000 {
            let file = dir.path().join(format!("incoming/{i}"));
            fs::write(&file, "").unwrap();
            assert_eq!(service.boxes.deliver("t1", &[file]).error, None);
        }
        end.store(true, Ordering::Relaxed);
        looking.join().unwrap();
        assert_eq!(service.engine.transfers(), [Value::Null; 0]);
        assert!(service.boxes.known.hold().is_empty());
        service.engine.shutdown();
    }

    #[test]
    fn files_without_a_box() {
        let dir = TempDir::new();
        let at = |name: &str| dir.path().join(name);
        fs::create_dir_all(at("incoming/Trip/day 1")).unwrap();
        fs::create_dir_all(at("Downloads")).unwrap();
        for name in ["Trip/day 1/a", "b"] {
            fs::write(at("incoming").join(name), name).unwrap();
        }
        let service = service(dir.path());
        service.begin();
        assert_eq!(ended(&service, "done")["files"], json!(["Trip", "b"]));
        assert!(at("Downloads/Trip/day 1/a").exists() && at("Downloads/b").exists());
        assert_eq!(fs::read_dir(at("incoming")).unwrap().count(), 0);
        service.engine.shutdown();
    }

    #[test]
    fn the_system_is_nobody() {
        let dir = TempDir::new();
        let service = service(dir.path());
        service.begin();
        let kept = || serde_json::from_slice::<Value>(&fs::read(service.state_file()).unwrap()).unwrap();
        let another = User::from_json(&if cfg!(windows) { json!("S-1-5-21-1-2-3-1002") } else { json!(1001) }).unwrap();
        for (who, owner) in [(None, somebody()), (Some(&another), another.to_json()), (None, another.to_json())] {
            service.act(who, "SetReceiveMode", &Args(&[json!("everyone"), json!(0)])).unwrap();
            assert_eq!((&kept()["owner"], &kept()["receive_mode"]), (&owner, &"everyone".into()));
        }
        service.engine.shutdown();
    }

    #[test]
    fn arguments() {
        let list = [json!("a"), json!(true), json!(600), json!(["x", "y"]), json!(1i64 << 40)];
        let args = Args(&list);
        assert_eq!(args.text(0).unwrap(), "a");
        assert!(args.yes(1).unwrap());
        assert_eq!(args.number(2).unwrap(), 600);
        assert_eq!(args.texts(3).unwrap(), ["x", "y"]);
        assert_eq!(args.text(9).unwrap_err().to_string(), "Argument 10 has to be text");
        assert!(args.number(4).is_err() && args.texts(0).is_err() && args.yes(0).is_err());
    }
}
