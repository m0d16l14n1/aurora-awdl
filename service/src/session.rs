// SPDX-License-Identifier: GPL-2.0-only
//! The part of the desktop program that is not its interface: the shared clipboard and the second display.
//!
//! The interface starts `aurora-awdl session` and speaks lines of JSON with it: what to do on the standard
//! input, what happened on the standard output. It ends when the input is closed. docs/ui.md lists the messages.

use std::io::{BufRead, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use crate::Result;
use crate::clip::hub::{Hub, Places, local_path};
use crate::clip::screen::LockWatch;
use crate::clip::{Device, Told};
use crate::sidecar::{DisplayServer, NO_PICTURE, Options};
use crate::util::Lock;

/// How long a device may pair once the user has asked for it
const PAIR_TIME: Duration = Duration::from_secs(600);

/// Where the messages go
struct Out(Mutex<Box<dyn Write + Send>>);

impl Out {
    fn say(&self, message: &Value) {
        let mut out = self.0.hold();
        // If the program is gone, the end of the input follows
        let _ = writeln!(out, "{message}").and_then(|()| out.flush());
    }
}

/// Passes on what the clipboard has to say
struct Ear {
    out: Arc<Out>,
    hub: Mutex<Weak<Hub>>,
    /// What was last said about it. Held until that is out: the last one that is said is the newest one.
    last: Mutex<Value>,
}

impl Told for Ear {
    fn copied(&self, who: &str, what: &str) {
        self.out.say(&json!({"t": "copied", "who": who, "what": what}));
    }

    fn notice(&self, text: &str) {
        self.out.say(&json!({"t": "notice", "text": text}));
    }

    fn state(&self) {
        let mut last = self.last.hold();
        let hub = self.hub.hold().upgrade();
        let Some(s) = hub.map(|hub| hub.status()) else { return };
        let device = |d: &Device| json!({"id": d.id, "name": d.name, "kind": d.kind, "online": d.online});
        let now = json!({"t": "clip", "connected": s.connected, "on": s.on, "error": s.error, "status": s.line, "apple": s.apple,
                         "paired": s.paired.iter().map(device).collect::<Vec<_>>()});
        if *last != now {
            self.out.say(&now);
            *last = now;
        }
    }

    fn pair(&self, name: &str, digits: &str) {
        self.out.say(&json!({"t": "pair", "name": name, "digits": digits}));
    }

    fn pair_end(&self, name: Option<&str>, why: &str) {
        self.out.say(&json!({"t": "pair_end", "name": name.unwrap_or_default(), "why": why}));
    }

    fn allow(&self, id: &str, name: &str) {
        self.out.say(&json!({"t": "allow", "id": id, "name": name}));
    }
}

// ------------------------------------------------------------------------------------------ the second display

/// One that runs. It is stopped when it is dropped.
trait Display: Send {
    /// Where to open it
    fn url(&self) -> String;
    fn backend(&self) -> &'static str;
    /// No more pictures will come
    fn over(&self) -> bool;
    /// There was one
    fn showed(&self) -> bool;
}

impl Display for DisplayServer {
    fn url(&self) -> String {
        self.urls().first().cloned().unwrap_or_default()
    }

    fn backend(&self) -> &'static str {
        DisplayServer::backend(self)
    }

    fn over(&self) -> bool {
        DisplayServer::over(self)
    }

    fn showed(&self) -> bool {
        DisplayServer::showed(self)
    }
}

type OnEnd = Box<dyn Fn() + Send>;
/// Starts one. That may take long: the user is asked.
type Make = Box<dyn Fn(OnEnd) -> Result<Box<dyn Display>> + Send + Sync>;

#[derive(Default)]
struct Now {
    /// Counts the switches: what a slow start brings may no longer be wanted
    switches: u64,
    display: Option<Box<dyn Display>>,
}

struct Screen {
    out: Arc<Out>,
    make: Make,
    /// Held while something is said about it, so that the last word is the truth
    now: Mutex<Now>,
}

impl Screen {
    /// The answer tells when the one that was there is gone.
    fn switch(self: &Arc<Self>, on: bool) -> Receiver<()> {
        let mut now = self.now.hold();
        now.switches += 1;
        let gone = end(now.display.take());
        self.say(if on { "starting" } else { "off" }, "");
        if on {
            let (screen, switch) = (self.clone(), now.switches);
            thread::spawn(move || screen.start(switch));
        }
        gone
    }

    fn start(self: Arc<Self>, switch: u64) {
        let screen = self.clone();
        let made = catch_unwind(AssertUnwindSafe(|| (self.make)(Box::new(move || {
            // It is still at it when it says so, and cannot be stopped from there
            let screen = screen.clone();
            thread::spawn(move || screen.ended(switch));
        }))));
        let mut now = self.now.hold();
        if now.switches != switch {
            drop(now);
            return; // and what was made ends
        }
        match made {
            Ok(Ok(display)) if display.over() => {
                self.say("off", why(&*display));
                drop(now);
            }
            Ok(Ok(display)) => {
                self.out.say(&json!({"t": "display", "state": "on", "url": display.url(), "backend": display.backend(), "error": ""}));
                now.display = Some(display);
            }
            Ok(Err(e)) => self.say("off", &e.to_string()),
            Err(_) => self.say("off", "something went wrong"),
        }
    }

    /// By itself: the desktop ended it, for example. If it is not there yet, `start` sees that.
    fn ended(&self, switch: u64) {
        let mut now = self.now.hold();
        if now.switches == switch && let Some(display) = now.display.take() {
            self.say("off", why(&*display));
            end(Some(display));
        }
    }

    fn say(&self, state: &str, error: &str) {
        self.out.say(&json!({"t": "display", "state": state, "error": error}));
    }
}

/// Why it is over: nothing to say if it had worked
fn why(display: &dyn Display) -> &'static str {
    if display.showed() { "" } else { NO_PICTURE }
}

/// Stop it, which may take a moment
fn end(display: Option<Box<dyn Display>>) -> Receiver<()> {
    let (done, gone) = channel();
    if let Some(display) = display {
        thread::spawn(move || {
            drop(display);
            drop(done);
        });
    }
    gone
}

// ------------------------------------------------------------------------------------------------ all of it

pub struct Session {
    ear: Arc<Ear>,
    hub: Arc<Hub>,
    screen: Arc<Screen>,
    lock: Mutex<Option<LockWatch>>,
}

impl Session {
    /// The messages go to `out`. `awdl` is the interface that devices are looked for on.
    pub fn start(out: impl Write + Send + 'static, awdl: &str) -> Result<Session> {
        let ifname = awdl.to_string();
        let display: Make = Box::new(move |on_end| {
            let options = Options { ifname: ifname.clone(), on_end: Some(on_end), ..Options::default() };
            DisplayServer::start(options).map(|d| Box::new(d) as _)
        });
        let session = Self::with(out, |told| Hub::new(Places::usual(), awdl, told), display)?;
        let hub = session.hub.clone();
        let lock = LockWatch::start(move |locked| hub.pause(locked)).inspect_err(|e| log::info!("Whether the screen is locked is not known: {e}"));
        *session.lock.hold() = lock.ok();
        Ok(session)
    }

    fn with(out: impl Write + Send + 'static, hub: impl FnOnce(Arc<dyn Told>) -> Arc<Hub>, make: Make) -> Result<Session> {
        let out = Arc::new(Out(Mutex::new(Box::new(out))));
        let ear = Arc::new(Ear { out: out.clone(), hub: Mutex::default(), last: Mutex::default() });
        let hub = hub(ear.clone());
        *ear.hub.hold() = Arc::downgrade(&hub);
        ear.state(); // the first thing the interface hears is how it is
        hub.start()?;
        Ok(Session { ear, hub, screen: Arc::new(Screen { out, make, now: Mutex::default() }), lock: Mutex::default() })
    }

    /// Ends all of it. What was fetched from other devices, and what we show them, is gone then. No longer than
    /// this for each of the two.
    pub fn stop(&self, time: Duration) {
        *self.lock.hold() = None;
        let gone = self.screen.switch(false);
        self.hub.stop(time);
        let _ = gone.recv_timeout(time);
    }

    /// Do what these lines say, until there are no more. A bad one does no harm to the others.
    pub fn feed(&self, lines: impl BufRead) {
        for line in lines.split(b'\n') {
            let Ok(line) = line else { return };
            let Ok(message @ Value::Object(_)) = serde_json::from_slice(&line) else {
                if !line.trim_ascii().is_empty() {
                    log::warn!("a line that is no message");
                }
                continue;
            };
            if catch_unwind(AssertUnwindSafe(|| self.handle(&message))).is_err() {
                log::error!("{} failed", message["do"]);
            }
        }
    }

    fn handle(&self, message: &Value) {
        let text = |key: &str| message[key].as_str().unwrap_or_default();
        let yes = |key: &str| message[key].as_bool().unwrap_or(false);
        let hub = &self.hub;
        match text("do") {
            "hint" => hub.hint(),
            "copy" if message["text"].is_string() => drop(hub.copy_text(text("text"))),
            "copy" => {
                let paths: Vec<PathBuf> = message["paths"].as_array().into_iter().flatten().filter_map(Value::as_str).map(PathBuf::from).collect();
                hub.copy_files(&paths);
            }
            "clip" => hub.set_on(yes("on")),
            "pair_open" => hub.open_pairing(PAIR_TIME),
            "pair_close" => hub.close_pairing(),
            "pair_answer" => hub.answer(yes("yes")),
            "unpair" => hub.remove(text("id").into()),
            "allow" => hub.allow(text("id").into(), yes("yes")),
            "import" => {
                let out = self.ear.out.clone();
                hub.import(local_path(text("url")), move |done| {
                    let (what, why) = done.map_or_else(|e| ("", e.to_string()), |what| (what, String::new()));
                    out.say(&json!({"t": "imported", "what": what, "why": why}));
                });
            }
            "forget" => hub.forget(),
            "display" => drop(self.screen.switch(yes("on"))),
            other => log::warn!("there is nothing like {other:?} to do"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;
    use crate::clip::hub::tests::hub;
    use crate::clip::testing::Desk;
    use crate::clip::{apple::tests::Air, wait_for};
    use crate::util::TempDir;
    use std::io;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl Write for Lines {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.hold().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Lines {
        fn said(&self, kind: &str) -> Vec<Value> {
            let lines = String::from_utf8(self.0.hold().clone()).unwrap();
            lines.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|m| m["t"] == kind).collect()
        }

        fn states(&self) -> Vec<String> {
            self.said("display").iter().map(|m| m["state"].as_str().unwrap().into()).collect()
        }
    }

    /// Displays that were made, and how the next ones are
    #[derive(Default)]
    struct Shop {
        delay: Mutex<Duration>,
        error: AtomicBool,
        /// They end before they are there
        short: AtomicBool,
        ends: Mutex<Vec<OnEnd>>,
        running: AtomicUsize,
    }

    struct Fake {
        shop: Arc<Shop>,
        over: bool,
    }

    impl Display for Fake {
        fn url(&self) -> String {
            "http://[fe80::1]:7000/pair/1".into()
        }
        fn backend(&self) -> &'static str {
            "portal"
        }
        fn over(&self) -> bool {
            self.over
        }
        fn showed(&self) -> bool {
            !self.over
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            self.shop.running.fetch_sub(1, Ordering::AcqRel);
        }
    }

    struct Rig {
        dir: TempDir,
        desk: Arc<Desk>,
        lines: Lines,
        shop: Arc<Shop>,
        session: Session,
    }

    fn rig() -> Rig {
        let (dir, desk, lines, shop) = (TempDir::new(), Arc::new(Desk::default()), Lines::default(), Arc::new(Shop::default()));
        let sold = shop.clone();
        let make: Make = Box::new(move |on_end| {
            thread::sleep(*sold.delay.hold());
            if sold.error.load(Ordering::Acquire) {
                return Err(Error::bad("no portal"));
            }
            let over = sold.short.load(Ordering::Acquire);
            if over {
                on_end();
            }
            sold.ends.hold().push(on_end);
            sold.running.fetch_add(1, Ordering::AcqRel);
            Ok(Box::new(Fake { shop: sold.clone(), over }))
        });
        let session = Session::with(lines.clone(), |told| hub(dir.path(), &desk, told, &Air::default()), make).unwrap();
        Rig { dir, desk, lines, shop, session }
    }

    impl Rig {
        fn wait_states(&self, states: &[&str]) {
            wait_for(&format!("{states:?}"), || self.lines.states() == states);
        }

        fn running(&self) -> usize {
            self.shop.running.load(Ordering::Acquire)
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            self.session.stop(Duration::from_secs(5));
        }
    }

    #[test]
    fn what_it_is_told_and_tells() {
        let rig = rig();
        let first = &rig.lines.said("clip")[0];
        assert_eq!((&first["paired"], &first["on"], &first["apple"]), (&json!([]), &json!(true), &json!(false)));
        wait_for("clipboard", || rig.lines.said("clip").last().unwrap()["connected"] == true);
        assert_eq!(rig.lines.said("clip").last().unwrap()["status"], "No devices yet");
        let file = rig.dir.path().join("a é.txt");
        std::fs::write(&file, "in a file").unwrap();
        let feed = |messages: &[Value]| rig.session.feed(messages.iter().map(|m| format!("{m}\n")).collect::<String>().as_bytes());

        rig.session.feed(&b"not json\n[1]\n\n\xff\n{\"do\": \"what?\"}\n{\"do\": 7}\n{}\n{\"do\": \"copy\", \"text\": \"x\"}"[..]);
        assert_eq!(rig.desk.text(), "x");
        feed(&[json!({"do": "copy", "paths": [file, "/nonexistent/gone"]})]);
        assert_eq!(rig.desk.text(), "in a file");
        feed(&[json!({"do": "hint"}), json!({"do": "copy"}), json!({"do": "clip", "on": false})]);
        wait_for("off", || rig.lines.said("clip").last().unwrap()["status"] == "Off");
        feed(&[json!({"do": "pair_open"}), json!({"do": "pair_answer", "yes": true}), json!({"do": "pair_close"})]);
        wait_for("end of pairing", || rig.lines.said("pair_end") == [json!({"t": "pair_end", "name": "", "why": ""})]);
        assert_eq!(rig.lines.said("clip").last().unwrap()["on"], true);
        feed(&[json!({"do": "unpair", "id": "7"}), json!({"do": "forget"}), json!({"do": "allow", "id": "7", "yes": false}),
               json!({"do": "import", "url": format!("file://{}/no%20such", rig.dir.path().display())})]);
        wait_for("answer", || rig.lines.said("imported").len() == 1);
        let answer = &rig.lines.said("imported")[0];
        assert_eq!(answer["what"], "");
        assert!(answer["why"].as_str().unwrap().ends_with("/no such"), "{answer}");

        let ear = &rig.session.ear;
        ear.copied("Ann’s iPhone", "picture");
        ear.notice("line\nline");
        ear.pair("Mac", "123456");
        ear.pair_end(Some("Mac"), "");
        ear.allow("ID", "Phone");
        let last = |kind| rig.lines.said(kind).pop().unwrap();
        assert_eq!(last("copied"), json!({"t": "copied", "who": "Ann’s iPhone", "what": "picture"}));
        assert_eq!(last("notice"), json!({"t": "notice", "text": "line\nline"}));
        assert_eq!(last("pair"), json!({"t": "pair", "name": "Mac", "digits": "123456"}));
        assert_eq!(last("pair_end"), json!({"t": "pair_end", "name": "Mac", "why": ""}));
        assert_eq!(last("allow"), json!({"t": "allow", "id": "ID", "name": "Phone"}));
        let count = rig.lines.said("clip").len();
        ear.state();
        assert_eq!(rig.lines.said("clip").len(), count, "nothing has changed");
    }

    #[test]
    fn a_display_on_and_off() {
        let rig = rig();
        rig.session.feed(&b"{\"do\": \"display\", \"on\": true}\n"[..]);
        rig.wait_states(&["starting", "on"]);
        let on = rig.lines.said("display").pop().unwrap();
        assert_eq!((&on["url"], &on["backend"]), (&json!("http://[fe80::1]:7000/pair/1"), &json!("portal")));
        rig.session.feed(&b"{\"do\": \"display\", \"on\": false}\n"[..]);
        rig.wait_states(&["starting", "on", "off"]);
        wait_for("end", || rig.running() == 0);
        // Its end is no news any more
        rig.shop.ends.hold()[0]();
        drop(rig.session.screen.switch(true));
        rig.wait_states(&["starting", "on", "off", "starting", "on"]);
        // And this one ends by itself
        rig.shop.ends.hold()[1]();
        rig.wait_states(&["starting", "on", "off", "starting", "on", "off"]);
        wait_for("end", || rig.running() == 0);
        assert_eq!(rig.lines.said("display").pop().unwrap()["error"], "");
    }

    #[test]
    fn a_display_that_is_not_wanted_any_more() {
        let rig = rig();
        *rig.shop.delay.hold() = Duration::from_millis(50);
        for on in [true, false, true] {
            drop(rig.session.screen.switch(on));
        }
        rig.wait_states(&["starting", "off", "starting", "on"]);
        wait_for("end of the first one", || rig.shop.ends.hold().len() == 2 && rig.running() == 1);
        thread::sleep(Duration::from_millis(20));
        assert_eq!(rig.lines.states().len(), 4);
    }

    #[test]
    fn a_display_that_does_not_start() {
        let rig = rig();
        rig.shop.error.store(true, Ordering::Release);
        drop(rig.session.screen.switch(true));
        rig.wait_states(&["starting", "off"]);
        assert_eq!(rig.lines.said("display").pop().unwrap()["error"], "no portal");
        // It is over before it is there
        rig.shop.error.store(false, Ordering::Release);
        rig.shop.short.store(true, Ordering::Release);
        drop(rig.session.screen.switch(true));
        rig.wait_states(&["starting", "off", "starting", "off"]);
        assert_eq!(rig.lines.said("display").pop().unwrap()["error"], NO_PICTURE);
        wait_for("end", || rig.running() == 0);
    }
}
