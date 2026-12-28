// SPDX-License-Identifier: GPL-2.0-only
//! The engine on the loopback interface, with a radio that does as it is told.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::link::{State as LinkState, System};
use crate::mdns::Listener;
use crate::serve::{Place, Places};
use crate::tlv::Heard;
use crate::upload::Granted;
use crate::util::{TempDir, token_hex};

const A_WHILE: Duration = Duration::from_secs(10);
const NONE: &Value = &Value::Null;

struct Radio {
    there: bool,
    /// As mDNS gets to know it: with a wrong one it does not start
    index: u32,
    up: bool,
    /// What a look at it finds, until it is turned on the next time
    looks: Option<LinkState>,
    /// It fails to turn on so many times
    refuse: u32,
    /// The next look at it panics, or turning it on
    broken: bool,
    /// So does the next news of this name, or of a transfer in this state
    broken_news: Option<&'static str>,
    services: Vec<u8>,
    /// It does not take so many of them
    refuse_services: u32,
    turned_off: usize,
}

struct Fake(Arc<Mutex<Radio>>);

impl System for Fake {
    fn find(&self) -> Option<Interface> {
        let r = self.0.hold();
        r.there.then(|| Interface { name: "lo".into(), index: r.index, mac: [2, 0, 0, 0, 0, 1], ipv6: Ipv6Addr::LOCALHOST })
    }
    fn state(&self) -> LinkState {
        let mut r = self.0.hold();
        assert!(!std::mem::take(&mut r.broken), "this is part of a test");
        r.looks.unwrap_or(LinkState { index: r.index, up: true, carrier: true })
    }
    fn why_not(&self) -> (String, String) {
        ("No radio".into(), String::new())
    }
    fn set_up(&self, on: bool) -> io::Result<()> {
        let mut r = self.0.hold();
        r.turned_off += usize::from(!on);
        assert!(!(on && std::mem::take(&mut r.broken)), "this is part of a test");
        if on && r.refuse > 0 {
            r.refuse -= 1;
            return Err(io::Error::other("no luck"));
        }
        (r.up, r.looks) = (on, None);
        Ok(())
    }
    fn silence(&self, _: bool) {}
    fn set_address(&self, _: &Interface) -> io::Result<()> {
        Ok(())
    }
    fn usable(&self, _: &Interface) -> bool {
        true
    }
    fn set_host(&self, _: &str) -> io::Result<()> {
        Ok(())
    }
    fn set_services(&self, tlvs: &[u8]) -> io::Result<()> {
        let mut r = self.0.hold();
        if r.refuse_services > 0 {
            r.refuse_services -= 1;
            return Err(io::Error::other("not now"));
        }
        r.services = tlvs.into();
        Ok(())
    }
    fn peers(&self) -> Vec<Mac> {
        Vec::new()
    }
    fn services(&self) -> Vec<Heard> {
        Vec::new()
    }
    fn sessions(&self) -> Option<u64> {
        Some(1)
    }
}

type Told = Arc<Mutex<Vec<(&'static str, Vec<Value>)>>>;

struct Air {
    engine: Arc<Engine>,
    radio: Arc<Mutex<Radio>>,
    told: Told,
    _dir: TempDir,
}

impl Drop for Air {
    fn drop(&mut self) {
        self.engine.shutdown();
    }
}

impl std::ops::Deref for Air {
    type Target = Arc<Engine>;
    fn deref(&self) -> &Arc<Engine> {
        &self.engine
    }
}

fn air_with(change: impl FnOnce(&mut Options)) -> Air {
    let dir = TempDir::new();
    let mut options = Options {
        name: "Air".into(), model: "MacBookAir".into(), port: 0, quic: false, quic_port: 0, quiet_start: Duration::ZERO,
        bluetooth: None, neighbors: false, staging: dir.path().join("in"), certificate: Some(dir.path().join("tls")),
        known: Some(dir.path().join("known.json")), deliver: None, room: None,
        times: Times {
            ask: Duration::from_secs(5), refused_for: Duration::from_secs(5), refused_again: Duration::from_millis(20),
            retry: [100, 100, 30_000].map(Duration::from_millis).into(), link_check: Duration::from_secs(3600),
            unused: Duration::from_millis(300),
        },
    };
    change(&mut options);
    let radio = Radio { there: true, index: 1, up: false, looks: None, refuse: 0, broken: false, broken_news: None, services: vec![], refuse_services: 0, turned_off: 0 };
    let radio = Arc::new(Mutex::new(radio));
    let told = Told::default();
    let to = told.clone();
    let of = radio.clone();
    let tell: Tell = Box::new(move |signal, args| {
        let broken = of.hold().broken_news.take_if(|what| signal == *what || signal == "TransferChanged" && args[0]["state"] == **what);
        assert!(broken.is_none(), "this is part of a test");
        to.hold().push((signal, args));
    });
    let engine = Engine::new(Link::on("lo", Box::new(Fake(radio.clone()))), options, tell).unwrap();
    Air { engine, radio, told, _dir: dir }
}

fn air() -> Air {
    air_with(|_| {})
}

#[track_caller]
fn wait_for<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + A_WHILE;
    loop {
        if let Some(found) = ready() {
            return found;
        }
        assert!(Instant::now() < end, "waited in vain for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[track_caller]
fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    wait_for(what, || ready().then_some(()));
}

fn phone(instance: &str, ip: &str, port: u16) -> SharePeer {
    SharePeer { instance_id: instance.into(), service_name: format!("{instance}.{SHARE_SERVICE}"), host_name: "iphone.local.".into(),
                ipv6: ip.parse().unwrap(), port, flags: 1, ifname: "lo".into(), last_seen: Instant::now() }
}

type Asking = std::thread::JoinHandle<bool>;

impl Air {
    #[track_caller]
    fn turn_on(&self) {
        self.set_enabled(true);
        wait_until("AWDL to be on", || self.state()["enabled"] == true);
    }

    fn stop_of_this_run(&self) -> Arc<Event> {
        self.engine.state.hold().on.as_ref().unwrap().stop.clone()
    }

    fn told(&self, signal: &str) -> Vec<Vec<Value>> {
        self.told.hold().iter().filter(|(s, _)| *s == signal).map(|(_, args)| args.clone()).collect()
    }

    fn statuses(&self) -> Vec<String> {
        self.told("StateChanged").iter().map(|args| args[0]["status"].as_str().unwrap().into()).collect()
    }

    /// Links that went to the desktop, and if they open by themselves
    fn links(&self) -> Vec<(String, bool)> {
        self.told("HandoffReceived").iter().map(|a| (a[0]["value"].as_str().unwrap().into(), a[0]["auto_open"] == true)).collect()
    }

    /// Somebody asks, on a thread of its own
    fn asked(&self, change: impl FnOnce(&mut http::Offer)) -> Asking {
        self.asked_while(change, || false)
    }

    fn asked_while(&self, change: impl FnOnce(&mut http::Offer), mut gone: impl FnMut() -> bool + Send + 'static) -> Asking {
        let mut offer = http::Offer {
            sender: "Phone".into(), model: "iPhone".into(), files: vec![json!({"FileName": "a"})], remote: "fe80::1".into(), total: 1,
            ..http::Offer::default()
        };
        change(&mut offer);
        let engine = self.engine.clone();
        std::thread::spawn(move || engine.ask(&mut offer, &mut gone))
    }

    #[track_caller]
    fn say(&self, yes: bool) {
        let offer = wait_for("the request", || self.offers().first().cloned());
        assert!(self.answer(offer["id"].as_str().unwrap(), yes, false));
    }

    fn last(&self) -> Value {
        self.transfers().pop().unwrap()
    }

    fn transfer(&self, id: &str) -> Value {
        self.transfers().into_iter().find(|t| t["id"] == id).unwrap()
    }

    #[track_caller]
    fn ended(&self, id: &str) -> Value {
        wait_for("the transfer to end", || {
            Some(self.transfer(id)).filter(|t| !["waiting", "sending", "receiving"].contains(&t["state"].as_str().unwrap()))
        })
    }

    /// What a server does for one upload on the last yes
    fn upload(&self, names: &[&str]) -> Value {
        let id = self.last()["id"].as_str().unwrap().to_string();
        let grant = self.grants.take("fe80::1", &[]).unwrap();
        assert_eq!(grant.id, id);
        self.started(Started { id: "u", remote: "fe80::1", total: 0, cancel: Arc::new(|| {}), ask: &grant.id });
        let dir = &self.options.staging;
        let files: Vec<PathBuf> = names.iter().map(|name| {
            let link = name.ends_with(".webloc");
            std::fs::write(dir.join(name), if link { plist::webloc(&format!("https://{name}.example")).unwrap() } else { b"x".into() }).unwrap();
            dir.join(name)
        }).collect();
        let ok = self.received("u", &files, "fe80::1");
        Receiver::ended(&***self, "u", "fe80::1", ok, "");
        self.transfer(&id)
    }

    fn file(&self) -> Bundle {
        Bundle::made("Фото 1.jpg", vec![7; 300_000])
    }

    fn send_to(&self, port: u16) -> String {
        Listener::peer(&***self, &phone("abc", "::1", port));
        self.send("abc", self.file()).unwrap()
    }
}

// ------------------------------------------------------------------------------------------------ on and off

#[test]
fn off_while_it_starts() {
    let air = air_with(|o| o.quiet_start = Duration::from_secs(60));
    air.set_enabled(true);
    wait_until("the quiet start", || air.radio.hold().up);
    let began = Instant::now();
    air.set_enabled(false);
    assert!(began.elapsed() < Duration::from_secs(2));
    wait_until("the interface to go down", || air.radio.hold().turned_off > 0);
    assert_eq!((air.state()["enabled"].clone(), air.state()["status"].clone()), (false.into(), "off".into()));
    air.radio.hold().up = true; // on already: nothing to begin quietly
    air.turn_on();
}

#[test]
fn on_again_while_it_turns_off() {
    let air = air();
    air.turn_on();
    std::thread::scope(|scope| {
        let life = air.life.hold(); // nothing can end yet
        scope.spawn(|| air.set_enabled(false));
        wait_until("the switch", || air.state()["status"] == "off");
        air.set_enabled(true);
        drop(life);
    });
    wait_until("AWDL to be on", || air.state()["enabled"] == true);
}

#[test]
fn an_off_that_comes_late() {
    // One program turns it off, and has not taken it down yet when another one has turned it on again
    let air = air();
    air.turn_on();
    let first = air.engine.state.hold().cancel.clone();
    air.set_enabled(false);
    air.turn_on();
    air.stop_running(&first, false);
    assert_eq!((air.state()["enabled"].clone(), air.state()["status"].clone()), (true.into(), "on".into()));
    // Nor does a lost interface start it again while it is being turned off
    let stop = air.stop_of_this_run();
    air.engine.state.hold().status = Status::Off;
    air.radio.hold().looks = Some(LinkState { index: 0, up: false, carrier: false });
    let mut rounds = Rounds::default();
    (0..2 * BAD_LOOKS).for_each(|_| air.watch_link(&mut rounds, &stop));
    assert_eq!(air.state()["status"], "off");
}

#[test]
fn a_failed_start_undoes_everything() {
    let air = air_with(|o| o.times.retry = vec![Duration::from_secs(30)]);
    air.radio.hold().index = 999_999;
    air.set_enabled(true);
    wait_until("the error", || air.state()["status"] == "error");
    assert!(air.state()["detail"].as_str().unwrap().starts_with("AWDL did not start: "));
    assert_eq!((air.state()["enabled"].clone(), air.state()["wanted"].clone()), (false.into(), true.into()));
    assert_eq!(air.radio.hold().turned_off, 1);
    air.radio.hold().index = 1;
    air.turn_on(); // at once, not in thirty seconds
}

#[test]
fn a_failed_start_is_tried_again() {
    let air = air();
    air.radio.hold().refuse = 2;
    air.turn_on();
    assert_eq!(air.statuses(), ["starting", "error", "starting", "error", "starting", "on"]);
    // Turned off between two tries it stays off
    air.set_enabled(false);
    air.radio.hold().refuse = 9;
    air.set_enabled(true);
    wait_until("the error", || air.state()["status"] == "error");
    air.set_enabled(false);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!((air.state()["status"].clone(), air.state()["wanted"].clone()), ("off".into(), false.into()));
}

#[test]
fn a_start_with_a_bug_in_it_is_tried_again() {
    let air = air();
    air.radio.hold().broken = true;
    air.turn_on();
    assert_eq!(air.statuses(), ["starting", "error", "starting", "on"]);
}

#[test]
fn it_waits_for_the_interface() {
    let air = air_with(|o| o.times.link_check = Duration::from_millis(30));
    air.radio.hold().there = false;
    air.set_enabled(true);
    std::thread::sleep(Duration::from_millis(200));
    let state = air.state();
    assert_eq!((&state["status"], &state["detail"], &state["wanted"]), (&"unavailable".into(), &"No radio".into(), &true.into()));
    assert_eq!(air.statuses().len(), 1); // and says so once
    air.radio.hold().there = true;
    wait_until("AWDL to be on", || air.state()["enabled"] == true);
}

#[test]
fn it_starts_again_when_the_interface_is_lost() {
    let air = air();
    for (index, up, carrier) in [(0, false, false), (2, true, true), (1, false, false), (1, true, false)] {
        air.turn_on();
        let (first, mut rounds) = (air.stop_of_this_run(), Rounds::default());
        let mut look = |looks: Option<LinkState>| {
            air.radio.hold().looks = looks;
            air.watch_link(&mut rounds, &first);
        };
        let bad = Some(LinkState { index, up, carrier });
        for looks in [bad, bad, bad, None, bad, bad, bad] {
            look(looks); // a moment is nothing
        }
        assert_eq!(air.state()["status"], "on");
        look(bad);
        wait_until("a new start", || {
            let s = air.engine.state.hold();
            s.status == Status::On && s.on.as_ref().is_some_and(|on| !Arc::ptr_eq(&on.stop, &first))
        });
        assert!(first.is_set());
        air.set_enabled(false);
    }
}

#[test]
fn the_driver_gets_our_services_in_the_end() {
    let air = air();
    air.turn_on();
    let (stop, mut rounds) = (air.stop_of_this_run(), Rounds::default());
    let mut look = || air.look_at_driver(&mut rounds, &stop);
    air.radio.hold().refuse_services = 2;
    air.set_receive_mode("everyone", 0).unwrap();
    assert!(air.radio.hold().services.is_empty());
    wait_until("our services to be in", || {
        look();
        !air.radio.hold().services.is_empty()
    });
    // And out of there: what is no longer so must not be written later
    air.radio.hold().refuse_services = 2;
    air.set_receive_mode("off", 0).unwrap();
    assert!(!air.radio.hold().services.is_empty());
    wait_until("our services to be out", || {
        look();
        air.radio.hold().services.is_empty()
    });
    look();
    assert!(air.radio.hold().services.is_empty());
}

#[test]
fn a_device_that_does_not_hear_us() {
    let air = air_with(|o| o.quiet_start = Duration::from_secs(1));
    air.turn_on();
    air.set_receive_mode("everyone", 0).unwrap();
    // The last of three questions, one second apart, comes now
    let (stop, mut rounds, start) = (air.stop_of_this_run(), Rounds::default(), Instant::now() - Duration::from_secs(2));
    let there = || !air.radio.hold().services.is_empty();
    let asks = |ip: &str, at: u64| for s in 0..3 {
        air.asked_at(ip.parse().unwrap(), false, start + Duration::from_secs(at + s));
    };
    assert!(there());
    asks("::1", 0); // that is this computer
    assert!(there());
    let upload = air.add_unknown(&mut air.engine.state.hold(), "fe80::2");
    asks("fe80::1", 0);
    assert!(!there());
    air.asked_at("fe80::1".parse().unwrap(), true, start + Duration::from_secs(4));
    assert_eq!(air.state()["status"], "on");
    assert_eq!(air.transfer(&upload)["state"], "receiving"); // nothing was interrupted
    assert_eq!(air.radio.hold().turned_off, 0);
    wait_until("our services to be back", || {
        air.look_at_driver(&mut rounds, &stop);
        there()
    });
}

#[test]
fn on_and_off_from_many_sides() {
    let air = air();
    std::thread::scope(|scope| {
        for i in 0..4 {
            let air = &air;
            scope.spawn(move || for n in 0..10 {
                air.set_enabled((i + n) % 2 == 0);
                let _ = air.set_receive_mode(["everyone", "off", "contacts"][n % 3], 0);
                Listener::peer(&***air, &phone("abc", "::1", 1));
            });
        }
    });
    air.turn_on();
    assert_eq!(air.state()["status"], "on");
    air.set_enabled(false);
    assert_eq!((air.state()["enabled"].clone(), air.statuses().pop().unwrap()), (false.into(), "off".into()));
}

// ------------------------------------------------------------------------------------------------ who may send

#[test]
fn everyone_for_ten_minutes() {
    let air = air();
    assert!(air.set_receive_mode("everyone", 600).is_err()); // nothing to begin while it is off
    assert!(air.set_receive_mode("friends", 0).is_err());
    air.turn_on();
    let limited = |before: &str| {
        air.set_receive_mode(before, 0).unwrap();
        air.set_receive_mode("everyone", 600).unwrap();
        let st = air.state();
        assert_eq!(st["receive_mode"], "everyone");
        assert!((599..=600).contains(&st["remaining"].as_i64().unwrap()));
        assert!((st["until"].as_f64().unwrap() - unix_time() - 600.0).abs() < 5.0);
        st["lasting_mode"].as_str().unwrap().to_string()
    };
    for (before, after) in [("off", "off"), ("contacts", "contacts"), ("everyone", "contacts")] {
        assert_eq!(limited(before), after);
        air.end_limit(&mut air.engine.state.hold());
        assert_eq!(air.state()["receive_mode"], "everyone");
        air.told.hold().clear();
        {
            let mut s = air.engine.state.hold();
            s.window.as_mut().unwrap().until = Some(since_boot());
            air.end_limit(&mut s);
        }
        let st = air.state();
        assert_eq!((&st["receive_mode"], &st["receiving"], &st["until"]), (&after.into(), &(after != "off").into(), &0.into()));
        assert_eq!(air.told("StateChanged").len(), 1);
        assert_eq!(air.radio.hold().services.is_empty(), after == "off");
        assert!(!air.asked(|_| {}).join().unwrap()); // a stranger, once the time is up
    }
    // Changing one's mind, and turning it off and on, both end the time limit
    limited("contacts");
    air.set_receive_mode("everyone", 0).unwrap();
    assert_eq!(air.state()["until"], 0);
    limited("contacts");
    air.set_enabled(false);
    assert_eq!(air.state()["receive_mode"], "contacts");
    air.turn_on();
    assert_eq!((air.state()["receive_mode"].clone(), air.state()["remaining"].clone()), ("contacts".into(), (-1).into()));
}

#[test]
fn a_time_limit_ends_after_a_bad_turn_too() {
    let air = air_with(|o| o.times.link_check = Duration::ZERO);
    air.turn_on();
    air.set_receive_mode("everyone", 600).unwrap();
    air.radio.hold().broken = true;
    wait_until("the bad turn", || !air.radio.hold().broken);
    air.engine.state.hold().window.as_mut().unwrap().until = Some(since_boot());
    wait_until("the end", || air.state()["receive_mode"] == "off");
}

#[test]
fn requests() {
    let air = air();
    air.turn_on();
    air.set_receive_mode("everyone", 0).unwrap();
    // The sender gives up
    let gone = Arc::new(Event::default());
    let hung_up = gone.clone();
    let asking = air.asked_while(|_| {}, move || hung_up.is_set());
    wait_until("the request", || !air.offers().is_empty());
    gone.set();
    assert!(!asking.join().unwrap());
    assert!(air.offers().is_empty());
    assert_eq!(air.told("OfferClosed").pop().unwrap()[1], "gone");
    // One device cannot fill the screen with questions
    let waiting: Vec<Asking> = (0..MAX_OFFERS_PER_PEER + 2).map(|_| air.asked(|_| {})).collect();
    wait_until("the surplus to be turned down", || waiting.iter().filter(|t| t.is_finished()).count() == 2);
    assert_eq!(air.offers().len(), MAX_OFFERS_PER_PEER);
    // Turning AWDL off answers those that are left
    air.told.hold().clear();
    let began = Instant::now();
    air.set_enabled(false);
    assert!(waiting.into_iter().all(|t| !t.join().unwrap()));
    assert!(began.elapsed() < Duration::from_secs(2));
    assert_eq!(air.told("OfferClosed").iter().map(|a| a[1].as_str().unwrap()).collect::<Vec<_>>(), ["gone"; MAX_OFFERS_PER_PEER]);
    assert!(!air.answer("o1", true, false));
}

/// A connection that requests can come over
fn connection(air: &Air) -> Arc<Granted> {
    let place = Place::take(&Arc::new(Places::new(8, 8)), "fe80::1").unwrap();
    Arc::new(Granted::new(air.engine.clone(), Arc::new(place)))
}

#[test]
fn a_request_with_very_many_files() {
    let air = air();
    air.turn_on();
    air.set_receive_mode("everyone", 0).unwrap();
    // The request as it comes from the network
    let link = connection(&air);
    let ask = |all: Plist| {
        let (engine, link, body) = (air.engine.clone(), link.clone(), all.to_binary());
        let asking = std::thread::spawn(move || http::respond(&*engine, "/Ask", &body, &link, &mut || false).0);
        (wait_for("the request", || air.offers().first().cloned()), asking)
    };
    let file = |name: String, kind: &str| {
        plist::dict([("FileName", name.into()), ("FileType", kind.into()), ("FileSize", Plist::Int(3 << 20)), ("FileIsDirectory", false.into())])
    };
    let mut files: Vec<Plist> = (0..2000).map(|i| file(format!("IMG_{i}.heic"), "public.heic")).collect();
    let (shown, asking) = ask(plist::dict([("SenderComputerName", "Phone".into()), ("Files", Plist::Array(files.clone()))]));
    assert_eq!((&shown["count"], &shown["total"]), (&2000.into(), &(2000u64 * (3 << 20)).into()));
    assert_eq!(shown["files"].as_array().unwrap().len(), MAX_SHOWN);
    air.say(true);
    assert_eq!(asking.join().unwrap(), 200);
    assert_eq!((&air.last()["count"], &air.last()["total"]), (&2000.into(), &shown["total"]));
    assert!(air.grants.take("fe80::1", &[]).unwrap().max_bytes > 2000 * (3 << 20)); // there is room for all of them
    // Something else among the photos is shown, wherever it is and whatever it is said to be
    for kind in ["public.data", "public.heic"] {
        files.push(file("tool.exe".into(), kind));
        let (shown, asking) = ask(plist::dict([("Files", Plist::Array(files.clone()))]));
        assert_eq!(shown["files"].as_array().unwrap().last().unwrap()["name"], "tool.exe");
        air.say(false);
        assert_eq!(asking.join().unwrap(), 401);
        files.pop();
    }
    // The number of links is the true one too
    let (shown, asking) = ask(plist::dict([("Items", Plist::Array(vec!["text".into(); 300]))]));
    air.say(true);
    assert_eq!((asking.join().unwrap(), &shown["count"], &air.last()["count"]), (200, &300.into(), &300.into()));
    // So many that they would fill the memory while the question waits
    let all = plist::dict([("Files", Plist::Array(vec![plist::dict([("FileName", "a".into())]); http::MAX_FILES + 1]))]);
    assert_eq!(http::respond(&**air, "/Ask", &all.to_binary(), &link, &mut || false).0, 400);
}

#[test]
fn very_many_files_arrive() {
    let ((other, port), air) = (receiver(), air());
    air.turn_on();
    let (from, long) = (TempDir::new(), "Отпуск у моря ".repeat(8));
    let live = (0..300).flat_map(|i| ["HEIC", "MOV"].map(|end| format!("{long}{i}.{end}")));
    let paths: Vec<PathBuf> = live.chain(["Anna.vcf".into(), "Text.txt".into()]).map(|name| from.path().join(name)).collect();
    for path in &paths {
        std::fs::write(path, path.to_str().unwrap()).unwrap();
    }
    Listener::peer(&**air, &phone("abc", "::1", port));
    let id = air.send("abc", Bundle::from_paths(&paths).unwrap()).unwrap();
    let shown = wait_for("the request", || other.offers().first().cloned());
    assert_eq!((&shown["count"], shown["files"].as_array().unwrap().len()), (&602.into(), MAX_SHOWN + 2));
    other.say(true);
    assert_eq!(air.ended(&id)["state"], "done");
    let got = other.ended(other.last()["id"].as_str().unwrap());
    assert_eq!((&got["state"], &got["count"], got["files"].as_array().unwrap().len()), (&"done".into(), &602.into(), 602));
    let mut here: Vec<String> = got["paths"].as_array().unwrap().iter().map(|p| std::fs::read_to_string(p.as_str().unwrap()).unwrap()).collect();
    here.sort();
    let mut sent: Vec<&str> = paths.iter().map(|p| p.to_str().unwrap()).collect();
    sent.sort();
    assert_eq!(here, sent);
}

#[test]
fn a_request_with_very_long_words() {
    let air = air();
    air.turn_on();
    air.set_receive_mode("everyone", 0).unwrap();
    let long = || Plist::from("x".repeat(3 << 20));
    let file = plist::dict([("FileName", long()), ("FileType", long()), ("FileBomPath", long()), ("FileIcon", Plist::Data(vec![1; 3 << 20]))]);
    let body = plist::dict([("SenderComputerName", long()), ("SenderModelName", long()), ("SenderID", long()), ("Files", Plist::Array(vec![file]))]).to_binary();
    let (engine, link) = (air.engine.clone(), connection(&air));
    let asking = std::thread::spawn(move || http::respond(&*engine, "/Ask", &body, &link, &mut || false).0);
    let shown = wait_for("the request", || air.offers().first().cloned());
    assert!(shown.to_string().len() < 5000, "{} bytes", shown.to_string().len()); // the bus closes the connection over a message that is too big
    air.say(false);
    assert_eq!(asking.join().unwrap(), 401);
}

#[test]
fn a_request_nobody_answers() {
    let air = air_with(|o| o.times.ask = Duration::from_millis(100));
    air.turn_on();
    air.set_receive_mode("everyone", 0).unwrap();
    assert!(!air.asked(|_| {}).join().unwrap());
    assert_eq!(air.told("OfferClosed").pop().unwrap()[1], "expired");
    assert!(air.transfers().is_empty());
}

#[test]
fn who_is_let_in_without_asking() {
    let air = air();
    air.turn_on();
    air.set_receive_mode("contacts", 0).unwrap();
    air.trust(&Trust { name: "Phone", sender_id: "abc", auto_accept: true, ..Trust::default() });
    air.trust(&Trust { name: "Tablet", auto_accept: true, ..Trust::default() }); // known by its name only
    let link = |url: &str| json!({"URL": url});
    let ask = |sender: &str, id: &str, url: &str| {
        let (sender, id, items) = (sender.to_string(), id.to_string(), vec![link(url)]);
        air.asked(move |o| (o.sender, o.sender_id, o.files, o.items) = (sender, id, vec![], items))
    };
    assert!(ask("Phone", "ABC", "https://a.example").join().unwrap());
    let tablet = ask("Tablet", "", "https://b.example");
    air.say(true);
    assert!(tablet.join().unwrap());
    let renewed = ask("Phone", "other", "https://c.example"); // the phone with a new ID, or somebody who took the name
    let shown = wait_for("the request", || air.offers().first().cloned());
    assert_eq!((&shown["trusted"], &shown["new_id"]), (&false.into(), &true.into()));
    air.say(false);
    assert!(!renewed.join().unwrap());
    assert!(!ask("Stranger", "other", "https://d.example").join().unwrap());
    assert_eq!(air.told("OfferAdded").len(), 2); // nobody was asked about the stranger
    // A page opens only where the user said yes
    assert_eq!(air.links(), [("https://a.example".into(), false), ("https://b.example".into(), true)]);
    assert!(air.transfers().iter().all(|t| t["state"] == "done"));
    assert!(air.grants.take("fe80::1", &[]).is_none()); // and a yes to a link is not one to files
}

#[test]
fn the_user_hears_about_a_stranger() {
    let air = air();
    air.turn_on();
    air.set_receive_mode("contacts", 0).unwrap();
    let ask = |n: u8| air.asked(move |o| (o.sender, o.remote) = (format!("Phone\n{n}"), format!("fe80::{n}"))).join().unwrap();
    assert!(!ask(1) && !ask(1)); // its second try is no news
    assert_eq!(air.told("RequestRefused"), [[Value::from("Phone 1"), "phone".into()]]);
    for n in 2..9 {
        assert!(!ask(n));
    }
    assert_eq!(air.told("RequestRefused").len(), MAX_REFUSALS); // no flood of them
    air.set_receive_mode("off", 0).unwrap();
    air.engine.state.hold().refusals.clear();
    assert!(!ask(9));
    assert_eq!(air.told("RequestRefused").len(), MAX_REFUSALS); // nobody may send, and the user wanted it so
}

#[test]
fn ids_of_another_run() {
    let ids = |air: &Air| {
        let mut s = air.engine.state.hold();
        [s.new_id('t'), s.new_id('t')]
    };
    let first = ids(&air());
    std::thread::sleep(Duration::from_millis(3));
    let second = ids(&air());
    assert!(first[0] != first[1] && !second.contains(&first[0]) && !second.contains(&first[1]));
}

#[test]
fn yes_and_from_now_on() {
    let air = air();
    air.turn_on();
    air.set_receive_mode("everyone", 0).unwrap();
    let asking = air.asked(|o| o.sender_id = "abc".into());
    let id = wait_for("the request", || Some(air.offers().first()?["id"].as_str()?.to_string()));
    assert!(air.answer(&id, true, true));
    assert!(asking.join().unwrap());
    assert_eq!(air.known_devices()[0]["name"], "Phone");
    assert_eq!(air.last()["trusted"], true);
    assert!(air.asked(|o| o.sender_id = "abc".into()).join().unwrap());
}

#[test]
fn a_known_phone_with_a_new_id() {
    let air = air();
    air.turn_on();
    air.set_receive_mode("contacts", 0).unwrap();
    air.trust(&Trust { name: "Phone", model: "iPhone", sender_id: "abc", auto_accept: true, ..Trust::default() });
    let ask = |id: &'static str| air.asked(move |o| o.sender_id = id.into());
    let asking = ask("def");
    let id = wait_for("the request", || Some(air.offers().first()?["id"].as_str()?.to_string()));
    assert!(air.answer(&id, true, true));
    assert!(asking.join().unwrap());
    assert_eq!(air.known_devices().len(), 1); // still one device, and known by both
    for id in ["def", "ABC"] {
        assert!(ask(id).join().unwrap());
    }
    assert_eq!(air.told("OfferAdded").len(), 1);
}

// ------------------------------------------------------------------------------------------------ taking files

#[test]
fn links_that_nobody_was_asked_about() {
    let air = air();
    air.turn_on();
    air.set_receive_mode("everyone", 0).unwrap();
    let cases: [(&str, &[&str], &[(&str, bool)]); 4] = [
        ("photo.jpg", &["photo.jpg", "x.webloc"], &[]),
        ("a.webloc", &["a.webloc"], &[("https://a.webloc.example", true)]),
        ("b.webloc", &["b.webloc", "c.webloc"], &[("https://b.webloc.example", false), ("https://c.webloc.example", false)]),
        ("d.webloc", &["d.webloc", "photo.jpg"], &[("https://d.webloc.example", false)]),
    ];
    for (asked, sent, links) in cases {
        air.told.hold().clear();
        let asking = air.asked(|o| o.files = vec![json!({"FileName": asked})]);
        air.say(true);
        assert!(asking.join().unwrap());
        let got = air.upload(sent);
        assert_eq!((&got["state"], &got["files"]), (&"done".into(), &json!(sent)));
        assert_eq!(air.links(), links.iter().map(|(url, open)| (url.to_string(), *open)).collect::<Vec<_>>());
    }
}

#[test]
fn cancel_one_of_two() {
    let air = air();
    air.turn_on();
    air.set_receive_mode("everyone", 0).unwrap();
    for name in ["one", "two"] {
        let asking = air.asked(|o| o.files = vec![json!({"FileName": name})]);
        air.say(true);
        asking.join().unwrap();
    }
    let ids: Vec<String> = air.transfers().iter().map(|t| t["id"].as_str().unwrap().into()).collect();
    assert!(air.cancel(&ids[0]));
    assert!(!air.cancel(&ids[0]) && !air.cancel("t99"));
    assert_eq!(air.grants.take("fe80::1", &[]).unwrap().id, ids[1]);
    assert_eq!((air.transfer(&ids[0])["state"].clone(), air.transfer(&ids[1])["state"].clone()), ("cancelled".into(), "receiving".into()));
}

#[test]
fn off_in_the_middle_of_an_upload() {
    let air = air();
    air.turn_on();
    air.set_receive_mode("everyone", 0).unwrap();
    let asking = air.asked(|_| {});
    air.say(true);
    asking.join().unwrap();
    let (id, stopped) = (air.last()["id"].as_str().unwrap().to_string(), Arc::new(Event::default()));
    let stop = stopped.clone();
    air.started(Started { id: "h3-u", remote: "fe80::1", total: 9, cancel: Arc::new(move || stop.set()), ask: &id });
    air.progress("h3-u", "fe80::1", 4, 9);
    let t = air.transfer(&id);
    assert_eq!((&t["done"], &t["total"], &t["transport"]), (&4.into(), &9.into(), &"h3".into()));
    air.set_enabled(false);
    assert!(stopped.is_set());
    Receiver::ended(&**air, "h3-u", "fe80::1", false, "cancelled");
    assert_eq!(air.transfer(&id)["state"], "cancelled");
    assert!(!air.busy());
}

#[test]
fn an_upload_that_breaks_off_and_comes_again() {
    let air = air();
    air.turn_on();
    air.set_receive_mode("everyone", 0).unwrap();
    let asking = air.asked(|_| {});
    air.say(true);
    asking.join().unwrap();
    let id = air.last()["id"].as_str().unwrap().to_string();
    let begin = || air.started(Started { id: "u", remote: "fe80::1", total: 9, cancel: Arc::new(|| {}), ask: &id });
    begin();
    Receiver::ended(&**air, "u", "fe80::1", false, "the connection ended");
    assert_eq!((air.last()["state"].clone(), air.last()["error"].clone()), ("failed".into(), "the connection ended".into()));
    begin();
    assert_eq!((air.last()["state"].clone(), air.last()["error"].clone()), ("receiving".into(), "".into()));
    assert_eq!(air.transfers().len(), 1);
}

#[test]
fn it_waits_for_what_is_being_saved() {
    let go = Arc::new(Event::default());
    let wait = go.clone();
    let air = air_with(|o| o.deliver = Some(Arc::new(move |_, files| {
        wait.wait(A_WHILE);
        files.to_vec().into()
    })));
    air.turn_on();
    air.set_receive_mode("everyone", 0).unwrap();
    let asking = air.asked(|_| {});
    air.say(true);
    asking.join().unwrap();
    let got = air.upload(&["a"]);
    assert_eq!(got["state"], "receiving");
    assert!(!air.cancel(got["id"].as_str().unwrap())); // it is all here
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        go.set();
    });
    air.shutdown();
    assert_eq!(air.last()["state"], "done");
}

#[test]
fn files_of_an_earlier_run() {
    let air = air();
    let good = air.recover(None, vec!["a".into()], || vec!["/there/a".into()].into());
    let bad = air.recover(None, vec!["b".into()], || Moved::failed("the disk is full"));
    assert_eq!(air.ended(&good)["paths"], json!(["/there/a"]));
    assert_eq!(air.ended(&bad)["error"], "could not save the files: the disk is full");
    let bug = air.recover(None, vec!["c".into()], || panic!("this is part of a test"));
    assert_eq!(air.ended(&bug)["error"], "could not save the files: AWDL sharing has a bug here (its log says where)");
    assert_eq!(air.engine.state.hold().saving, 0);
}

#[test]
fn files_that_are_saved_bit_by_bit() {
    let air = air();
    let full = |files: &[&str]| Moved { files: files.iter().map(PathBuf::from).collect(), ..Moved::failed("the disk is full") };
    let id = air.recover(None, vec!["a".into(), "b".into()], move || full(&[]));
    assert_eq!(air.ended(&id)["error"], "could not save the files: the disk is full");
    let told = |n| wait_until("the news", || air.told("TransferChanged").len() == n);
    told(2); // that it came, and that it failed
    let again = |files: &'static [&str]| {
        assert_eq!(air.recover(Some(&id), vec![], move || full(files)), id);
        wait_until("another try", || air.engine.state.hold().saving == 0);
    };
    again(&[]);
    air.recover(Some(&id), vec![], || Moved::failed("the disk is full, in other words"));
    wait_until("another try", || air.engine.state.hold().saving == 0);
    told(2); // nothing new
    assert_eq!(air.transfer(&id)["error"], "could not save the files: the disk is full, in other words");
    again(&["/there/a"]);
    told(3);
    let t = air.transfer(&id);
    assert_eq!((&t["state"], &t["paths"]), (&"failed".into(), &json!(["/there/a"])));
    assert_eq!(t["error"], "could not save all the files, only 1 of them: the disk is full");
    air.recover(Some(&id), vec![], || vec!["/there/b".into()].into());
    told(4);
    let t = air.transfer(&id);
    assert_eq!((&t["state"], &t["error"], &t["paths"]), (&"done".into(), &"".into(), &json!(["/there/a", "/there/b"])));
    // One that is no longer in the list
    air.clear_finished();
    air.recover(Some(&id), vec![], move || full(&[]));
    wait_until("another try", || air.engine.state.hold().saving == 0);
    assert!(air.transfers().is_empty());
}

#[test]
#[cfg(unix)]
fn names_of_what_came_through_a_link() {
    let place = TempDir::new();
    std::os::unix::fs::symlink("elsewhere", place.path().join("in")).unwrap();
    std::fs::create_dir(place.path().join("elsewhere")).unwrap();
    let air = air_with(|o| o.staging = place.path().join("in"));
    air.turn_on();
    air.set_receive_mode("everyone", 0).unwrap();
    let asking = air.asked(|o| o.files = vec![json!({"FileName": "IMG_1.HEIC"})]);
    air.say(true);
    asking.join().unwrap();
    assert_eq!(air.last()["files"], json!(["IMG_1.HEIC"]));
    assert_eq!(air.upload(&["IMG_1.JPG"])["files"], json!(["IMG_1.JPG"])); // the sender made another file of it
}

#[test]
fn a_request_that_is_too_long() {
    let long = "x".repeat(1 << 20);
    let offer = http::Offer {
        sender: long.clone(), model: long.clone(), sender_id: long.clone(), files: vec![json!({"FileName": long, "FileType": long})],
        ..http::Offer::default()
    };
    assert!(shown_offer(&offer, false).to_string().len() < 2000);
}

#[test]
fn the_list_has_an_end() {
    let air = air();
    let mut s = air.engine.state.hold();
    for i in 0..KEEP_FINISHED + 30 {
        air.add_transfer(&mut s, Transfer::new(format!("x{i}"), Stage::Done));
    }
    assert_eq!(s.transfers.len(), KEEP_FINISHED);
    assert_eq!(s.transfers.last().unwrap().0, &format!("x{}", KEEP_FINISHED + 29));
}

// ------------------------------------------------------------------------------------------------ devices

#[test]
fn a_device_with_an_odd_name_for_itself() {
    let air = air();
    air.turn_on();
    for (i, instance) in ["0a1b2c3d4e5f", "x;touch y", "-h", "a.b", "a'b"].into_iter().enumerate() {
        Listener::peer(&**air, &phone(instance, &format!("fe80::{}", i + 1), 1));
    }
    let ids: Vec<String> = air.peers().iter().map(|p| p["id"].as_str().unwrap().into()).collect();
    assert_eq!(ids.len(), 5);
    assert!(ids.contains(&"0a1b2c3d4e5f".into()));
    assert!(ids.iter().all(|id| id.chars().all(|c| c.is_ascii_alphanumeric())), "{ids:?}");
    air.peer_gone("x;touch y");
    assert_eq!(air.peers().len(), 4);
    assert_eq!(air.told("PeersChanged").len(), 6);
    // Our own name is not in the list
    Listener::peer(&**air, &phone(&air.instance, "fe80::9", 1));
    assert_eq!(air.peers().len(), 4);
}

/// Takes connections and says nothing, as a phone that sleeps; its port, and how many there were
fn silent() -> (u16, Arc<AtomicUsize>) {
    let l = std::net::TcpListener::bind("[::1]:0").unwrap();
    let (port, count) = (l.local_addr().unwrap().port(), Arc::new(AtomicUsize::new(0)));
    let so_far = count.clone();
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        for link in l.incoming() {
            kept.push(link);
            so_far.fetch_add(1, Ordering::Relaxed);
        }
    });
    (port, count)
}

fn a_peer() -> Peer {
    Peer {
        id: String::new(), ipv6: Ipv6Addr::LOCALHOST, port: 1, host: "iphone.local.".into(), name: String::new(), model: String::new(),
        takes_files: true, resolved: false, resolving: false, fails: 0, ask_at: Instant::now(), quic_port: 0, last_seen: Instant::now(),
    }
}

/// A turn of the loop now
fn round(air: &Air) {
    air.round(&mut Rounds::default(), &Event::default());
}

#[test]
fn devices_that_go_and_come_back() {
    let (air, (port, asked)) = (air(), silent());
    air.turn_on();
    for _ in 0..20 {
        for i in 0..MAX_RESOLVING {
            let name = format!("p{i}");
            air.peer_gone(&name);
            Listener::peer(&**air, &phone(&name, "::1", port));
        }
        round(&air);
    }
    wait_until("the questions", || asked.load(Ordering::Relaxed) >= MAX_RESOLVING);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(asked.load(Ordering::Relaxed), MAX_RESOLVING); // as many as may be asked at once
}

#[test]
fn a_new_device_among_many_that_never_answer() {
    let ((_phone, port), air, (bad, _)) = (receiver(), air(), silent());
    air.turn_on();
    {
        let mut s = air.engine.state.hold(); // the loop sees them all at once
        for i in 0..150 {
            let id = format!("bad{i}");
            s.peers.insert(id.clone(), Peer { id, port: bad, fails: 1, ..a_peer() });
        }
        s.peers.insert("good".into(), Peer { id: "good".into(), port, ..a_peer() });
    }
    round(&air);
    let began = Instant::now();
    wait_until("its name", || air.peers().iter().any(|p| p["name"] == "Phone"));
    assert!(began.elapsed() < Duration::from_secs(2)); // the others take five seconds to fail
}

#[test]
fn a_new_device_when_the_list_is_full() {
    let air = air();
    air.turn_on();
    let (later, now) = (Instant::now() + Duration::from_secs(60), Instant::now());
    for i in 0..MAX_PEERS {
        let (id, fails) = (format!("p{i}"), if i == 7 { 3 } else { 1 });
        air.engine.state.hold().peers.insert(id.clone(), Peer { id, fails, ask_at: later, last_seen: now, ..a_peer() });
    }
    let (_socket, port) = closed_port();
    Listener::peer(&**air, &phone("new", "::1", port));
    let there = |id: &str| air.peers().iter().any(|p| p["id"] == id);
    assert_eq!((air.peers().len(), there("new"), there("p7")), (MAX_PEERS, true, false));
    // Those that have a name stay
    air.engine.state.hold().peers.values_mut().for_each(|p| p.resolved = true);
    Listener::peer(&**air, &phone("newer", "::1", port));
    assert_eq!((air.peers().len(), there("new"), there("newer")), (MAX_PEERS, true, false));
}

#[test]
fn a_device_that_gives_its_name_later() {
    let ((other, port), air) = (receiver(), air());
    other.engine.state.hold().name.clear();
    air.turn_on();
    Listener::peer(&**air, &phone("abc", "::1", port));
    round(&air);
    wait_until("an answer", || air.peers()[0]["resolved"] == true);
    assert_eq!(air.peers()[0]["name"], "iphone");
    other.set_name("Anna").unwrap();
    air.engine.state.hold().peers.get_mut("abc").unwrap().ask_at -= NAMELESS_AGAIN;
    round(&air);
    wait_until("its name", || air.peers()[0]["name"] == "Anna");
    assert!(!air.engine.state.hold().peers["abc"].to_ask(Instant::now() + 2 * NAMELESS_AGAIN)); // and that is enough
}

// ------------------------------------------------------------------------------------------------ sending

/// Nothing listens there, and nobody else gets that port as long as the socket is there.
fn closed_port() -> (socket2::Socket, u16) {
    let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
    socket.bind(&"[::1]:0".parse::<std::net::SocketAddr>().unwrap().into()).unwrap();
    let port = socket.local_addr().unwrap().as_socket_ipv6().unwrap().port();
    (socket, port)
}

fn answers_with(air: &Air, yes: bool) -> std::thread::JoinHandle<()> {
    let engine = air.engine.clone();
    std::thread::spawn(move || {
        let id = wait_for("the request", || Some(engine.offers().first()?["id"].as_str()?.to_string()));
        engine.answer(&id, yes, false);
    })
}

/// One that takes files, and the port it does that on
fn receiver() -> (Air, u16) {
    receiver_with(|_| {})
}

fn receiver_with(change: impl FnOnce(&mut Options)) -> (Air, u16) {
    let air = air_with(|o| {
        o.name = "Phone".into();
        change(o);
    });
    air.turn_on();
    air.set_receive_mode("everyone", 0).unwrap();
    let port = air.engine.state.hold().on.as_ref().unwrap().https.port();
    (air, port)
}

#[test]
fn from_one_to_the_other() {
    let ((phone, port), air) = (receiver(), air());
    air.turn_on();
    let answer = answers_with(&phone, true);
    let t = air.ended(&air.send_to(port));
    answer.join().unwrap();
    assert_eq!((&t["state"], &t["done"], &t["total"], &t["error"]), (&"done".into(), &300_000.into(), &300_000.into(), &"".into()));
    let got = phone.ended(phone.last()["id"].as_str().unwrap()); // the answer comes a little before the end
    assert_eq!((&got["state"], &got["files"]), (&"done".into(), &json!(["Фото 1.jpg"])));
    assert_eq!(std::fs::read(got["paths"][0].as_str().unwrap()).unwrap(), vec![7; 300_000]);
    // The name comes from the /Discover
    wait_until("its name", || air.peers()[0]["name"] == "Phone");
    assert_eq!((&air.peers()[0]["model"], &air.peers()[0]["kind"]), (&"MacBookAir".into(), &"laptop".into()));
    wait_until("the search to end", || air.state()["browsing"] == false);
    // A link arrives as one
    let answer = answers_with(&phone, true);
    let t = air.ended(&air.send_text("abc", " https://example.org/?a=1 ", "A/../b").unwrap());
    answer.join().unwrap();
    assert_eq!((&t["state"], &t["files"]), (&"done".into(), &json!(["A_.._b.webloc"])));
    wait_until("the link", || !phone.links().is_empty());
    assert_eq!(phone.links(), [("https://example.org/?a=1".into(), true)]);
    assert!(air.send("nobody", air.file()).is_err());
}

/// Whose yes an upload uses
fn many_shares<L: http::Link>(port: fn(&On) -> u16, link: impl Fn(SocketAddrV6) -> (L, Arc<Stop>)) {
    let air = air_with(|o| o.quic = true);
    air.turn_on();
    air.set_receive_mode("everyone", 0).unwrap();
    let to = SocketAddrV6::new(Ipv6Addr::LOCALHOST, port(air.state.hold().on.as_ref().unwrap()), 0, 0);
    let noise: Vec<u8> = (0..3_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let accepted = |name: &str| {
        let (link, stop) = link(to);
        let mut client = Client { link, sender: http::Sender { name: "Phone".into(), model: "iPhone".into(), id: "abc".into() } };
        let (files, answer) = (Bundle::made(name, noise.clone()), answers_with(&air, true));
        assert!(client.ask(&files).unwrap());
        answer.join().unwrap();
        assert_eq!(air.last()["files"], json!([name]));
        (client, files, air.last()["id"].as_str().unwrap().to_string(), stop)
    };
    let state = |id: &str| air.transfer(id)["state"].as_str().unwrap().to_string();

    // Two at once: each has its own
    let (mut one, first, a, _) = accepted("a");
    let (mut two, second, b, _) = accepted("b");
    two.upload(&second, &mut |_, _| {}).unwrap();
    assert_eq!((air.ended(&b)["state"].clone(), state(&a)), ("done".into(), "receiving".into()));
    one.upload(&first, &mut |_, _| {}).unwrap();
    assert_eq!(air.ended(&a)["state"], "done");
    assert!(one.upload(&first, &mut |_, _| {}).is_err()); // good for one

    // One breaks off, and the next is something else
    let (mut broken, files, c, stop) = accepted("c");
    assert!(broken.upload(&files, &mut |_, _| stop.now()).is_err());
    assert_eq!(air.ended(&c)["state"], "failed");
    let (mut next, files, d, _) = accepted("d");
    next.upload(&files, &mut |_, _| {}).unwrap();
    assert_eq!((air.ended(&d)["state"].clone(), state(&c)), ("done".into(), "failed".into()));
    assert!(next.upload(&files, &mut |_, _| {}).is_err());

    // The sender leaves with a yes: another connection may still use it
    let (mut left, files, e, _) = accepted("e");
    left.link.close();
    left.upload(&files, &mut |_, _| {}).unwrap();
    assert_eq!(air.ended(&e)["state"], "done");
    let (mut gone, files, f, _) = accepted("f");
    gone.link.close();
    assert!(air.busy());
    assert_eq!((air.ended(&f)["state"].clone(), air.transfer(&f)["error"].clone()), ("failed".into(), "The sender never sent the files".into()));
    assert!(!air.busy());
    // Also when nobody waits for it any more: a phone had to fetch the originals from its cloud first
    gone.upload(&files, &mut |_, _| {}).unwrap();
    assert_eq!(air.ended(&f)["state"], "done");
    // But not once it asks for something else
    let (mut gone, files, g, _) = accepted("g");
    gone.link.close();
    assert_eq!(air.ended(&g)["state"], "failed");
    let (mut next, others, h, _) = accepted("h");
    next.upload(&others, &mut |_, _| {}).unwrap();
    assert_eq!(air.ended(&h)["state"], "done");
    assert!(gone.upload(&files, &mut |_, _| {}).is_err());
}

#[test]
fn many_shares_over_https() {
    many_shares(|on| on.https.port(), |to| {
        let link = Https::new(to, A_WHILE);
        let stop = link.stop();
        (link, stop)
    });
}

#[test]
fn many_shares_over_http3() {
    many_shares(|on| on.h3.as_ref().unwrap().port(), |to| {
        let link = H3::new(to, A_WHILE);
        let stop = link.stop();
        (link, stop)
    });
}

#[test]
fn more_than_downloads_has_room_for() {
    let ((phone, port), air) = (receiver_with(|o| o.room = Some(Arc::new(|| Some(299_999)))), air());
    air.turn_on();
    let answer = answers_with(&phone, true);
    let t = air.ended(&air.send_to(port));
    answer.join().unwrap();
    assert_eq!(t["state"], "failed");
    assert_eq!(t["error"], "The other device has not enough free space");
    let got = phone.ended(phone.last()["id"].as_str().unwrap());
    assert_eq!(got["state"], "failed");
    assert!(got["error"].as_str().unwrap().starts_with("not enough disk space"), "{got}");
    assert_eq!(std::fs::read_dir(&phone.options.staging).unwrap().count(), 0);
}

#[test]
fn a_device_that_does_not_answer() {
    let air = air();
    air.turn_on();
    let (_socket, port) = closed_port();
    Listener::peer(&**air, &phone("abc", "::1", port));
    let silent = |air: &Air| air.peers().first().is_some_and(|p| p["silent"] == true && p["resolved"] == false);
    assert!(!silent(&air));
    wait_until("the device to count as silent", || {
        air.engine.state.hold().peers.values_mut().for_each(|p| p.ask_at = Instant::now());
        silent(&air)
    });
    assert!(air.told("PeersChanged").pop().unwrap()[0][0]["silent"] == true); // the programs know it too
}

#[test]
fn a_bug_while_it_sends() {
    let ((phone, port), air) = (receiver(), air());
    air.turn_on();
    let answer = answers_with(&phone, true);
    air.radio.hold().broken_news = Some("sending");
    let id = air.send_to(port);
    let t = air.ended(&id);
    assert_eq!((&t["state"], &t["error"]), (&"failed".into(), &"AWDL sharing has a bug here (its log says where)".into()));
    wait_until("the search to end", || air.state()["browsing"] == false);
    assert!(air.engine.state.hold().transfers[&id].stop.is_none());
    answer.join().unwrap();
    // The next one goes as always
    let answer = answers_with(&phone, true);
    assert_eq!(air.ended(&air.send_to(port))["state"], "done");
    answer.join().unwrap();
}

#[test]
fn a_bug_once_all_is_here() {
    let ((other, port), air) = (receiver(), air());
    air.turn_on();
    Listener::peer(&**air, &phone("abc", "::1", port));
    other.radio.hold().broken_news = Some("HandoffReceived");
    let answer = answers_with(&other, true);
    assert_eq!(air.ended(&air.send_text("abc", "https://example.org/", "A").unwrap())["state"], "done");
    answer.join().unwrap();
    let got = other.ended(other.last()["id"].as_str().unwrap());
    assert_eq!((&got["state"], &got["error"]), (&"failed".into(), &"could not hand over the files".into()));
    assert!(other.links().is_empty());
    assert!(other.options.staging.join("A.webloc").is_file()); // the next start finds it there
}

#[test]
fn it_says_no() {
    let ((phone, port), air) = (receiver(), air());
    air.turn_on();
    let answer = answers_with(&phone, false);
    assert_eq!(air.ended(&air.send_to(port))["state"], "declined");
    answer.join().unwrap();
    assert_eq!(phone.told("OfferAdded").len(), 1);
}

#[test]
fn a_phone_that_is_still_waking_up() {
    // It is in the list, but refuses connections until its receiver runs, on another port here
    let ((phone_air, port), air) = (receiver(), air());
    air.turn_on();
    let (_socket, closed) = closed_port();
    let id = air.send_to(closed);
    std::thread::sleep(Duration::from_millis(100));
    air.peer_gone("abc");
    Listener::peer(&**air, &phone("abc", "::1", port));
    let answer = answers_with(&phone_air, true);
    assert_eq!(air.ended(&id)["state"], "done");
    answer.join().unwrap();
}

#[test]
fn a_phone_that_keeps_refusing() {
    let air = air_with(|o| o.times.refused_for = Duration::from_millis(200));
    air.turn_on();
    let (_socket, port) = closed_port();
    let t = air.ended(&air.send_to(port));
    assert_eq!(t["state"], "failed");
    assert!(t["error"].as_str().unwrap().contains("Everyone for 10 Minutes"), "{t}");
}

#[test]
fn cancel_and_off_while_a_phone_refuses() {
    for off in [false, true] {
        let air = air_with(|o| (o.times.refused_for, o.times.refused_again) = (A_WHILE, A_WHILE));
        air.turn_on();
        let (_socket, port) = closed_port();
        let id = air.send_to(port);
        std::thread::sleep(Duration::from_millis(100));
        let began = Instant::now();
        if off { air.set_enabled(false) } else { assert!(air.cancel(&id)) }
        assert_eq!(air.ended(&id)["state"], "cancelled");
        assert!(began.elapsed() < Duration::from_secs(2));
    }
}

#[test]
fn cancel_while_the_other_side_thinks() {
    let ((phone, port), air) = (receiver(), air());
    air.turn_on();
    let id = air.send_to(port);
    wait_until("the request", || !phone.offers().is_empty());
    assert!(air.cancel(&id));
    assert_eq!(air.ended(&id)["state"], "cancelled");
    wait_until("the question to go away", || phone.offers().is_empty());
}

// ------------------------------------------------------------------------------------------------ small things

#[test]
fn small_things() {
    for (model, name, kind) in [("iPhone17,1", "", "phone"), ("iPad", "", "tablet"), ("MacBookAir", "x", "laptop"), ("Mac", "Mac mini", "desktop"),
                                ("RealityDevice", "Vision Pro", "other"), ("Mac17,1", "Air", "computer")] {
        assert_eq!(device_kind(model, name), kind);
    }
    let id = uuid(b"x");
    assert_eq!((id.len(), &id[14..15], id.matches('-').count()), (36, "4", 4));
    for n in 0..5 {
        let data = &b"\xff\x00\x10~?"[..n];
        assert_eq!(crate::util::unbase64(&base64(data)).unwrap(), data);
    }
    assert_eq!(base64(b"\xfb\xff"), "+/8=");
    let items = [json!("https://a"), json!({"url": "b"}), json!({"String": "text"}), json!({"Title": "http://c", "URL": ""}), json!({}), json!(1)];
    let want = [("url", "https://a"), ("url", "b"), ("text", "text"), ("url", "http://c")];
    assert_eq!(handoff_items(&items), want.map(|(kind, text)| (kind, text.to_string())));
    let shown = shown_offer(&http::Offer { items: vec![json!({"String": "a\nb"})], ..http::Offer::default() }, false);
    assert_eq!((&shown["files"][0]["name"], &shown["sender"]), (&"a b".into(), &"Unknown".into()));
    assert_eq!(&shown["files"][0]["size"], NONE);
    assert_ne!(token_hex(4), token_hex(4));
}
