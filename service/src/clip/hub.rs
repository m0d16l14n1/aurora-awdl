// SPDX-License-Identifier: GPL-2.0-only
//! The shared clipboard of one desktop session.
//!
//! This has the one connection to the desktop's clipboard and what shares it with other devices, keeps the
//! switch, and starts again after the desktop did. The program with the window has one of these; without the
//! window, `aurora-awdl clipboard run` does. What takes long is done on a thread of its own.

use std::fs::{self, File, TryLockError};
use std::os::unix::fs::OpenOptionsExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::apple::{self, Apple};
use super::data::{files_content, text_content};
use super::share::{Network, Share};
use super::{Board, Clipboard, Content, Device, Latest, Selection, Told, now, private_dir, replace_private};
use crate::companion::find::{Finder, Look};
use crate::util::{Event, Lock};
use crate::{Error, Result};

/// Until the next try to reach the desktop
const RECONNECT: [Duration; 5] = [Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(5), Duration::from_secs(15), Duration::from_secs(60)];

pub type Changed = Box<dyn Fn(&Selection) + Send + Sync>;
pub type Lost = Box<dyn Fn() + Send + Sync>;

/// The clipboard of a desktop, which can go away and come back. It calls `Changed` and `Lost` as `Clipboard` does.
pub trait Desktop: Board {
    fn start(&self) -> Result<()>;
    fn stop(&self);
    fn connected(&self) -> bool;
}

impl Desktop for Clipboard {
    fn start(&self) -> Result<()> {
        Clipboard::start(self)
    }

    fn stop(&self) {
        Clipboard::stop(self);
    }

    fn connected(&self) -> bool {
        Clipboard::connected(self)
    }
}

/// The folders for what is kept
#[derive(Clone, Debug)]
pub struct Places {
    pub config: PathBuf,
    pub cache: PathBuf,
    pub runtime: PathBuf,
}

impl Places {
    /// Those of the user who runs this
    pub fn usual() -> Places {
        let home = std::env::home_dir().unwrap_or_else(|| "/".into());
        let of = |variable, usual: PathBuf| std::env::var_os(variable).map(PathBuf::from).filter(|p| p.is_absolute()).unwrap_or(usual).join("aurora-awdl");
        // SAFETY: it only says who we are
        let run = format!("/run/user/{}", unsafe { libc::getuid() });
        Places {
            config: of("XDG_CONFIG_HOME", home.join(".config")).join("clipboard"),
            cache: of("XDG_CACHE_HOME", home.join(".cache")).join("clipboard"),
            runtime: of("XDG_RUNTIME_DIR", run.into()),
        }
    }

    /// The identity of an Apple device, see `apple::import`
    pub fn apple(&self) -> PathBuf {
        self.config.join("apple")
    }

    /// Our certificate, and the devices that are paired
    pub fn paired(&self) -> PathBuf {
        self.config.join("paired")
    }

    /// `pair::Devices` reads it
    pub fn devices(&self) -> PathBuf {
        self.paired().join("devices.json")
    }

    fn settings(&self) -> PathBuf {
        self.config.join("settings.json")
    }

    /// The switch. On, unless the user has turned it off.
    pub fn is_on(&self) -> bool {
        let settings: Option<Value> = fs::read(self.settings()).ok().and_then(|raw| serde_json::from_slice(&raw).ok());
        settings.and_then(|s| s["on"].as_bool()).unwrap_or(true)
    }

    fn keep(&self, on: bool) -> Result<()> {
        private_dir(&self.config)?;
        replace_private(&self.settings(), json!({"on": on}).to_string().as_bytes())
    }
}

/// How it is, for the user
#[derive(Clone, Debug, PartialEq)]
pub struct Status {
    /// Something can be put on the clipboard here
    pub connected: bool,
    pub on: bool,
    /// Why nothing can work; else empty
    pub error: String,
    pub line: String,
    /// There is the identity of an Apple device
    pub apple: bool,
    /// The devices that share both ways
    pub paired: Vec<Device>,
}

enum Job {
    Do(Box<dyn FnOnce(&Hub) + Send>),
    /// The desktop's clipboard went away
    Lost,
}

struct State {
    on: bool,
    error: String,
    /// None: not started, or stopped
    jobs: Option<Sender<Job>>,
}

pub struct Hub {
    places: Places,
    desk: Arc<dyn Desktop>,
    latest: Arc<Latest>,
    share: Arc<Share>,
    apple: Apple,
    told: Arc<dyn Told>,
    state: Mutex<State>,
    over: AtomicBool,
    ended: Event,
}

impl Hub {
    /// Nothing happens before `start`. `awdl` is the interface that Apple devices are looked for on, too.
    /// `Told::state` means that `status` may say something else now.
    pub fn new(places: Places, awdl: &str, told: Arc<dyn Told>) -> Arc<Hub> {
        let desk = |changed: Changed, lost: Lost| -> Arc<dyn Desktop> { Arc::new(Clipboard::new(changed, lost)) };
        Self::with(places, told, desk, Network::default(), Box::new(Finder::new(awdl)))
    }

    fn with(places: Places, told: Arc<dyn Told>, desk: impl FnOnce(Changed, Lost) -> Arc<dyn Desktop>, net: Network, look: Box<dyn Look>) -> Arc<Hub> {
        Arc::new_cyclic(|hub: &Weak<Hub>| {
            let (for_changed, for_lost) = (hub.clone(), hub.clone());
            let changed = move |selection: &Selection| {
                if let Some(hub) = for_changed.upgrade() {
                    hub.share.local_change(selection);
                }
            };
            let lost = move || {
                if let Some(hub) = for_lost.upgrade() {
                    hub.post(Job::Lost);
                }
            };
            let (desk, latest) = (desk(Box::new(changed), Box::new(lost)), Arc::new(Latest::default()));
            // The same one, as what each of the two needs of it
            let board: Arc<dyn Board> = desk.clone();
            let share = Share::with(&places.paired(), board.clone(), latest.clone(), &places.runtime.join("pasted"), told.clone(), net);
            let apple = Apple::new(&places.apple(), board, latest.clone(), &places.cache.join("apple"), told.clone(), look);
            let state = Mutex::new(State { on: places.is_on(), error: String::new(), jobs: None });
            Hub { places, desk, latest, share, apple, told, state, over: AtomicBool::new(false), ended: Event::default() }
        })
    }

    /// It runs until `stop`, whoever still has it.
    pub fn start(self: &Arc<Self>) -> Result<()> {
        let (send, jobs) = channel();
        {
            let mut state = self.state.hold();
            if state.jobs.is_some() || self.is_over() {
                return Ok(());
            }
            state.jobs = Some(send);
        }
        let hub = self.clone();
        thread::Builder::new().name("clip-hub".into()).spawn(move || hub.work(&jobs)).inspect_err(|_| self.state.hold().jobs = None)?;
        Ok(())
    }

    /// Ends everything, for good. What we had put on the clipboard is gone from it then. This waits for what is
    /// being done, but no longer than that.
    pub fn stop(&self, time: Duration) {
        self.over.store(true, Ordering::Release);
        let jobs = self.state.hold().jobs.take();
        if jobs.is_none() {
            return;
        }
        drop(jobs);
        // First, and not in turn: whoever looks at the files of other devices would hang without us
        self.halt();
        self.desk.stop();
        self.ended.wait(time);
    }

    fn is_over(&self) -> bool {
        self.over.load(Ordering::Acquire)
    }

    fn post(&self, job: Job) {
        if let Some(jobs) = &self.state.hold().jobs {
            let _ = jobs.send(job);
        }
    }

    fn later(&self, job: impl FnOnce(&Hub) + Send + 'static) {
        self.post(Job::Do(Box::new(job)));
    }

    // ------------------------------------------------------------------------------------------ the thread

    fn work(&self, jobs: &Receiver<Job>) {
        let (mut again, mut fails, mut claim) = (Some(Instant::now()), 0, None);
        while !self.is_over() {
            if again.is_some_and(|at| at <= Instant::now()) {
                match self.connect(&mut claim) {
                    Ok(()) => {
                        (again, fails) = (None, 0);
                        self.set_error("");
                        self.apply();
                    }
                    Err(e) => {
                        again = Some(Instant::now() + RECONNECT[fails.min(RECONNECT.len() - 1)]);
                        fails += 1;
                        self.set_error(&e.to_string());
                    }
                }
            }
            let job = match again {
                Some(at) => jobs.recv_timeout(at.saturating_duration_since(Instant::now())),
                None => jobs.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match job {
                Ok(Job::Do(job)) => {
                    if catch_unwind(AssertUnwindSafe(|| job(self))).is_err() {
                        log::error!("The shared clipboard: something that was to be done failed");
                    }
                }
                Ok(Job::Lost) if !self.desk.connected() => {
                    self.halt();
                    again = Some(Instant::now() + RECONNECT[0]);
                    self.set_error("The desktop's clipboard went away");
                }
                Ok(Job::Lost) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        // Something may have been started while `stop` was at it
        self.halt();
        self.desk.stop();
        drop(claim);
        self.ended.set();
    }

    fn connect(&self, claim: &mut Option<File>) -> Result<()> {
        if claim.is_none() {
            *claim = Some(self.claim()?);
        }
        self.desk.start()
    }

    /// Two of us would each fetch and offer the same things.
    fn claim(&self) -> Result<File> {
        private_dir(&self.places.runtime)?;
        let file = File::options().create(true).write(true).truncate(false).mode(0o600).open(self.places.runtime.join("clipboard.lock"))?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => Err(Error::bad("Already running in another window or program")),
            Err(TryLockError::Error(e)) => Err(e.into()),
        }
    }

    /// Run what the switch says. What runs already stays as it is.
    fn apply(&self) {
        if self.state.hold().on && self.desk.connected() && !self.is_over() {
            self.apple.start();
            self.share.start();
        } else {
            self.halt();
        }
        self.told.state();
    }

    fn halt(&self) {
        self.share.stop();
        self.apple.stop();
    }

    fn set_error(&self, error: &str) {
        {
            let mut state = self.state.hold();
            if state.error == error {
                return;
            }
            state.error = error.into();
        }
        self.told.state();
    }

    // ------------------------------------------------------------------------------------- what the user wants

    pub fn set_on(&self, on: bool) {
        self.keep(on);
        self.later(Hub::apply);
    }

    fn keep(&self, on: bool) {
        self.state.hold().on = on;
        if let Err(e) = self.places.keep(on) {
            self.told.notice(&format!("The shared clipboard is {} only until this program ends: {e}", if on { "on" } else { "off" }));
        }
    }

    /// While the screen is locked nobody pastes, and Apple devices need not be asked.
    pub fn pause(&self, locked: bool) {
        self.apple.pause(locked);
    }

    /// Bluetooth heard that something was copied on a device nearby.
    pub fn hint(&self) {
        if self.state.hold().on {
            self.apple.hint();
        }
    }

    /// Take over the identity of an Apple device from this folder. `done` gets what works now, or why it did not
    /// work, from another thread.
    pub fn import(&self, source: PathBuf, done: impl FnOnce(Result<&'static str>) + Send + 'static) {
        self.later(move |hub| {
            // If it runs, it has the files that were there before
            hub.apple.stop();
            let what = apple::import(&source, &hub.places.apple());
            hub.apply();
            done(what);
        });
    }

    pub fn forget(&self) {
        self.later(|hub| {
            hub.apple.stop();
            apple::forget(&hub.places.apple());
            hub.apply();
        });
    }

    /// The answer to `Told::allow`
    pub fn allow(&self, id: String, yes: bool) {
        self.later(move |hub| {
            if let Err(e) = hub.apple.allow(&id, yes) {
                hub.told.notice(&format!("That device cannot be remembered: {e}"));
            }
        });
    }

    /// Let a device pair, see `Share::open_pairing`. This also turns the switch on.
    pub fn open_pairing(&self, time: Duration) {
        self.later(move |hub| {
            if !hub.desk.connected() {
                let error = hub.state.hold().error.clone();
                return hub.told.pair_end(None, if error.is_empty() { "The clipboard is not there" } else { &error });
            }
            hub.keep(true);
            hub.apply();
            if let Err(e) = hub.share.open_pairing(time) {
                hub.told.pair_end(None, &e.to_string());
            }
        });
    }

    pub fn close_pairing(&self) {
        self.later(|hub| hub.share.close_pairing());
    }

    /// The answer to `Told::pair`
    pub fn answer(&self, same: bool) {
        self.share.answer(same);
    }

    pub fn remove(&self, id: String) {
        self.later(move |hub| {
            hub.share.remove(&id);
        });
    }

    // ------------------------------------------------------------------------------------------- the clipboard

    /// Put something on the clipboard here. False if that has to be done in another way.
    pub fn copy(&self, content: Content) -> bool {
        if content.is_empty() || !self.desk.connected() {
            return false;
        }
        let done = self.latest.put(now(), || self.desk.offer(content));
        done.inspect_err(|e| log::debug!("cannot set the clipboard: {e}")).is_ok_and(|there| there.is_some())
    }

    pub fn copy_text(&self, text: &str) -> bool {
        self.copy(text_content(text))
    }

    /// Files and folders. Those that are not there are left out.
    pub fn copy_files(&self, paths: &[PathBuf]) -> bool {
        let paths: Vec<PathBuf> = paths.iter().filter(|p| p.is_absolute()).cloned().collect();
        self.copy(files_content(&paths, true, true))
    }

    pub fn status(&self) -> Status {
        let (on, error) = {
            let state = self.state.hold();
            (state.on, state.error.clone())
        };
        let (apple, paired) = (apple::is_set_up(&self.places.apple()), self.share.devices());
        let here: Vec<&str> = paired.iter().filter(|d| d.online).map(|d| d.name.as_str()).collect();
        let trouble = self.share.error();
        let line = match () {
            () if !error.is_empty() => error.clone(),
            () if !on => "Off".into(),
            () if !trouble.is_empty() => trouble,
            () if !here.is_empty() && apple => format!("With {}. {}", here.join(", "), self.apple.status()),
            () if !here.is_empty() => format!("With {}", here.join(", ")),
            () if apple => self.apple.status(),
            () if paired.is_empty() => "No devices yet".into(),
            () => "No device in reach".into(),
        };
        Status { connected: error.is_empty() && self.desk.connected(), on, error, line, apple, paired }
    }
}

/// A path, or the address of a file
pub fn local_path(place: &str) -> PathBuf {
    super::data::path_of(place.as_bytes()).unwrap_or_else(|| Path::new(place).into())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::cert::Cert;
    use crate::clip::apple::tests::{Air, text};
    use crate::clip::data::{URI_LIST, paths_of};
    use crate::clip::pair::Devices;
    use crate::clip::testing::{Desk, Ear};
    use crate::clip::wait_for;
    use crate::companion::session::tests::{Fake, identity_files};
    use crate::util::TempDir;
    use std::sync::mpsc::TryRecvError;

    const SOON: Duration = Duration::from_secs(5);

    struct Rig {
        dir: TempDir,
        air: Air,
        desk: Arc<Desk>,
        hub: Arc<Hub>,
        said: Receiver<String>,
    }

    fn rig() -> Rig {
        rig_in(TempDir::new())
    }

    fn rig_in(dir: TempDir) -> Rig {
        let (air, desk, (say, said)) = (Air::default(), Arc::new(Desk::default()), channel());
        let hub = hub(dir.path(), &desk, Arc::new(Ear::new(say)), &air);
        Rig { dir, air, desk, hub, said }
    }

    pub(crate) fn hub(dir: &Path, desk: &Arc<Desk>, told: Arc<dyn Told>, air: &Air) -> Arc<Hub> {
        let places = Places { config: dir.join("config"), cache: dir.join("cache"), runtime: dir.join("run") };
        let net = Network { port: 0, name: Box::new(|| "desk".into()), lan: Box::new(|| None) };
        let made = desk.clone();
        Hub::with(places, told, move |changed, lost| {
            *made.tell.hold() = Some((changed, lost));
            made
        }, net, Box::new(air.clone()))
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            self.hub.stop(SOON);
        }
    }

    impl Rig {
        fn start(&self) {
            self.hub.start().unwrap();
            wait_for("the clipboard", || self.hub.status().connected);
        }

        fn line(&self) -> String {
            self.hub.status().line
        }
    }

    #[test]
    fn import_switch_forget() {
        let (rig, mac) = (rig(), Fake::start("Studio", Some(text("from the Mac"))));
        rig.air.add(&mac, "Studio", false);
        rig.start();
        assert_eq!((rig.line(), rig.hub.status().apple), ("No devices yet".into(), false));
        let (done, imported) = channel();
        let import = |from: &str| {
            let done = done.clone();
            rig.hub.import(rig.dir.path().join(from), move |what| done.send(what.map_err(|e| e.to_string())).unwrap());
            imported.recv().unwrap()
        };
        assert!(import("nowhere").unwrap_err().contains("not found"));
        identity_files(&rig.dir.path().join("from-mac"), &[&mac]);
        assert_eq!(import("from-mac"), Ok("text"));
        assert_eq!(rig.said.recv().unwrap(), "text from Studio");
        assert_eq!((rig.desk.text(), rig.line().starts_with("From Studio. Only text")), ("from the Mac".into(), true));
        rig.hub.set_on(false);
        wait_for("end", || mac.count(|f| &f.open) == 0 && !rig.hub.apple.running());
        assert_eq!((rig.line(), rig.hub.places.is_on()), ("Off".into(), false));
        rig.hub.set_on(true);
        wait_for("start", || rig.hub.apple.running());
        rig.hub.forget();
        wait_for("end", || !rig.hub.status().apple && !rig.hub.apple.running());
        assert_eq!(fs::read_dir(rig.hub.places.apple()).unwrap().count(), 0);
        mac.end();
    }

    #[test]
    fn paired_devices() {
        let rig = rig();
        rig.start();
        rig.hub.set_on(false);
        rig.hub.open_pairing(Duration::from_secs(60)); // turns it on
        wait_for("window", || rig.hub.share.running());
        assert!(rig.hub.status().on && rig.hub.places.is_on());
        rig.hub.close_pairing();
        assert_eq!(rig.said.recv().unwrap(), "None ");
        let id = Devices::new(&rig.hub.places.devices()).add(&Cert::make("mac").unwrap().chain[0], "Studio", "mac").unwrap().id;
        assert_eq!(rig.line(), "No device in reach");
        assert_eq!(rig.hub.status().paired.iter().map(|d| (d.name.as_str(), d.online)).collect::<Vec<_>>(), [("Studio", false)]);
        rig.hub.remove(id);
        wait_for("end", || rig.hub.status().paired.is_empty());
    }

    #[test]
    fn the_desktop_goes_and_comes() {
        let rig = rig();
        identity_files(&rig.hub.places.apple(), &[]);
        rig.desk.gone.store(true, Ordering::Release);
        rig.hub.start().unwrap();
        rig.hub.open_pairing(SOON);
        assert_eq!(rig.said.recv().unwrap(), "None No desktop");
        assert_eq!((rig.line(), rig.hub.status().connected, rig.hub.copy_text("x")), ("No desktop".into(), false, false));
        rig.desk.gone.store(false, Ordering::Release);
        wait_for("second try", || rig.hub.apple.running());
        assert_eq!(rig.hub.status().error, "");
        rig.desk.crash();
        wait_for("end", || !rig.hub.apple.running() && rig.line() == "The desktop's clipboard went away");
        rig.desk.gone.store(false, Ordering::Release);
        wait_for("return", || rig.hub.apple.running() && rig.hub.status().connected);
        assert!(rig.hub.copy_text("y"));
        assert_eq!(rig.desk.text(), "y");
    }

    #[test]
    fn only_one_has_the_clipboard() {
        let a = rig();
        a.start();
        let second = Arc::new(Desk::default());
        let b = hub(a.dir.path(), &second, Arc::new(Ear::new(channel().0)), &a.air);
        b.start().unwrap();
        wait_for("refusal", || b.status().error == "Already running in another window or program");
        assert!(!second.connected());
        a.hub.stop(SOON);
        assert!(!a.desk.connected());
        wait_for("second one", || b.status().connected);
        b.stop(SOON);
    }

    /// A file that has just arrived is not replaced by what a Mac had all along.
    #[test]
    fn what_we_put_there_is_newer() {
        let (rig, mac) = (rig(), Fake::start("Studio", Some(text("old"))));
        identity_files(&rig.hub.places.apple(), &[&mac]);
        mac.set(|s| s.away = true);
        rig.air.add(&mac, "Studio", false);
        rig.start();
        wait_for("call", || mac.count(|f| &f.calls) > 0);
        assert!(rig.hub.copy_text("just arrived"));
        mac.unlock();
        wait_for("question", || mac.count(|f| &f.asked) > 0);
        rig.desk.copy_text("copied here");
        rig.hub.stop(SOON);
        assert_eq!((rig.desk.text(), rig.said.try_recv()), ("copied here".into(), Err(TryRecvError::Empty)));
        assert!(!rig.hub.copy_text("after the end"));
        mac.end();
    }

    #[test]
    fn what_is_put_there() {
        let rig = rig();
        rig.start();
        let (note, folder) = (rig.dir.path().join("Note.txt"), rig.dir.path().join("a b"));
        fs::write(&note, "héllo").unwrap();
        fs::create_dir(&folder).unwrap();
        assert!(rig.hub.copy_files(&[note.clone()]));
        assert_eq!(rig.desk.text(), "héllo");
        assert!(rig.hub.copy_files(&[folder.clone(), rig.dir.path().join("gone")]));
        assert_eq!(paths_of(&rig.desk.get(URI_LIST).unwrap().get().unwrap()), [folder.clone()]);
        assert!(!rig.hub.copy_files(&[rig.dir.path().join("gone"), "relative".into()]), "what was there stays");
        assert_eq!(rig.desk.offers(), 2);
        assert_eq!(local_path("file:///a%20b/%C3%A9"), Path::new("/a b/é"));
        assert_eq!(local_path("/a%20b"), Path::new("/a%20b"));
    }

    #[test]
    fn the_switch_is_kept() {
        let dir = TempDir::new();
        let places = Places { config: dir.path().join("c"), cache: "/nonexistent".into(), runtime: "/nonexistent".into() };
        assert!(places.is_on());
        places.keep(false).unwrap();
        assert!(!places.is_on());
        for bad in ["", "[]", "{", r#"{"on": "yes"}"#] {
            fs::write(places.settings(), bad).unwrap();
            assert!(places.is_on());
        }
    }
}
