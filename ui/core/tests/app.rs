// SPDX-License-Identifier: GPL-2.0-only
//! What the interface shows and does, without a service, a bus or a window.

use awdl_ui_core::app::{App, Effect, Msg, Role};
use serde_json::{Value, json};
use std::collections::HashMap;

/// The app, and what it has given out so far
struct T {
    app: App,
    now: f64,
    parts: HashMap<String, Value>,
    last: Vec<Effect>,
}

fn state(more: Value) -> Value {
    let mut s = json!({"available": true, "wanted": true, "enabled": true, "status": "on", "detail": "", "receive_mode": "contacts",
                       "lasting_mode": "contacts", "until": 0, "name": "Air"});
    s.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    s
}

fn peer(id: &str, name: &str) -> Value {
    json!({"id": id, "name": name, "model": "iPhone17,1", "kind": "phone", "resolved": true, "takes_files": true})
}

fn moving(id: &str, dir: &str, state: &str, done: u64) -> Value {
    json!({"id": id, "direction": dir, "peer": "Mia", "peer_id": "p1", "files": ["a.txt"], "state": state, "done": done, "total": 1_000_000,
           "error": "", "paths": [], "trusted": false})
}

fn failed(id: &str, dir: &str, why: &str) -> Value {
    let mut t = moving(id, dir, "failed", 0);
    t["error"] = why.into();
    t
}

/// To p1, and this is the ID it gets
fn send_file(t: &mut T, id: &str) {
    t.ui("pick", json!({"files": ["/etc/hostname"]})).ui("send", json!({"id": "p1"}));
    let tag = t.last.iter().find_map(|e| match e { Effect::SendFiles { tag, .. } => Some(*tag), _ => None }).unwrap();
    t.tell(Msg::Reply { tag, result: Ok(id.into()) });
}

impl T {
    fn new(role: Role) -> T {
        let mut t = T { app: App::new(role, &json!({"helper": true, "tray": true})), now: 0.0, parts: HashMap::new(), last: vec![] };
        t.tell(Msg::Tick);
        t
    }

    fn up(more: Value, peers: Vec<Value>) -> T {
        let mut t = T::new(Role::App);
        t.tell(Msg::Up(json!({"state": state(more), "trusted": [], "contacts": [], "peers": peers, "offers": [], "transfers": []})));
        t
    }

    fn tell(&mut self, msg: Msg) -> &mut T {
        self.last = self.app.handle(self.now, msg);
        for e in &self.last {
            if let Effect::Emit(v) = e {
                match v["t"].as_str() {
                    Some("part") => self.parts.insert(v["name"].as_str().unwrap().into(), v["v"].clone()),
                    Some("list") => self.parts.insert(v["name"].as_str().unwrap().into(), v["rows"].clone()),
                    _ => None,
                };
            }
        }
        self
    }

    fn ui(&mut self, name: &str, args: Value) -> &mut T {
        self.tell(Msg::Ui { name: name.into(), args })
    }

    fn signal(&mut self, name: &str, arg: Value) -> &mut T {
        self.tell(Msg::Signal { name: name.into(), args: vec![arg] })
    }

    fn calls(&self) -> Vec<(u64, &str, Value)> {
        self.last.iter().filter_map(|e| match e {
            Effect::Call { tag, method, args } => Some((*tag, *method, args.clone())),
            _ => None,
        }).collect()
    }

    fn sent_to(&self) -> Vec<&str> {
        self.last.iter().filter_map(|e| match e { Effect::SendFiles { peer, .. } => Some(peer.as_str()), _ => None }).collect()
    }

    fn events(&self, kind: &str) -> Vec<Value> {
        self.last.iter().filter_map(|e| match e {
            Effect::Emit(v) if v["t"] == kind => Some(v.clone()),
            _ => None,
        }).collect()
    }

    /// The buttons of a notification
    fn actions(&self, of: &str) -> Vec<&str> {
        self.last.iter().filter_map(|e| match e {
            Effect::Notify { key, actions, .. } if key == of => Some(actions.iter().map(|a| a.0.as_str())),
            _ => None,
        }).flatten().collect()
    }

    fn notes(&self) -> Vec<(String, String)> {
        self.last.iter().filter_map(|e| match e {
            Effect::Notify { key, body, .. } => Some((key.clone(), body.clone())),
            _ => None,
        }).collect()
    }
}

#[test]
fn pages() {
    let mut t = T::new(Role::App);
    assert_eq!(t.parts["main"]["page"], "wait");
    t.tell(Msg::Down("it is not there".into()));
    assert_eq!((&t.parts["main"]["page"], &t.parts["main"]["line"], &t.parts["main"]["usable"]), (&json!("problem"), &json!("it is not there"), &json!(false)));
    let page = |more: Value| T::up(more, vec![]).parts["main"].clone();
    assert_eq!(page(json!({}))["page"], "ready");
    assert_eq!(page(json!({"enabled": false, "wanted": false, "status": "off"}))["page"], "off");
    assert_eq!(page(json!({"enabled": false, "status": "starting"}))["page"], "wait");
    let e = page(json!({"enabled": false, "status": "error", "detail": "AWDL did not start: no firmware"}));
    assert_eq!((e["page"].as_str(), e["line"].as_str()), (Some("retry"), Some("No firmware\nIt will be tried again by itself.")));
    let gone = page(json!({"available": false, "status": "unavailable", "enabled": false}));
    assert_eq!((gone["page"].as_str(), gone["usable"].as_bool()), (Some("problem"), Some(true)), "what is on can be turned off");
}

#[test]
fn a_choice_shows_at_once_and_goes_back_if_refused() {
    let mut t = T::up(json!({}), vec![]);
    t.ui("view", json!({"name": "window", "on": true}));
    t.ui("mode", json!({"mode": "everyone", "seconds": 600}));
    assert_eq!((&t.parts["main"]["mode"], &t.parts["main"]["timed"]), (&json!("everyone"), &json!(true)));
    let (_, method, args) = t.calls()[0].clone();
    assert_eq!((method, args), ("SetReceiveMode", json!(["everyone", 600])));
    // Once more: ten new minutes
    t.ui("mode", json!({"mode": "everyone", "seconds": 600}));
    assert_eq!((t.calls()[0].1, &t.calls()[0].2), ("SetReceiveMode", &json!(["everyone", 600])));
    let tag = t.calls()[0].0;
    t.tell(Msg::Reply { tag, result: Err("GDBus.Error:org.x: not allowed".into()) });
    assert_eq!(t.parts["main"]["mode"], "contacts");
    assert_eq!(t.events("toast")[0]["text"], "Not allowed");
    t.ui("power", json!({"on": false}));
    assert_eq!(t.parts["main"]["page"], "off");
    t.signal("StateChanged", state(json!({"enabled": false, "wanted": false, "status": "off"})));
    t.ui("power", json!({"on": true}));
    assert_eq!(t.parts["main"]["title"], "Starting…");
}

#[test]
fn a_request() {
    let offer = json!({"id": "o1", "sender": "Mia", "trusted": false, "kind": "phone", "files": [{"name": "a.jpg", "type": "public.jpeg"}], "total": 2_000_000});
    let mut t = T::up(json!({}), vec![]);
    t.signal("OfferAdded", offer.clone());
    assert_eq!(t.notes(), [("offer:o1".to_string(), "Would like to share a photo".to_string())]);
    assert_eq!(t.parts["offers"][0]["line"], "2.0 MB · a.jpg");
    t.signal("OfferAdded", offer.clone());
    assert!(t.notes().is_empty(), "once is enough");
    t.tell(Msg::Notice { key: "offer:o1".into(), action: "trust".into(), token: String::new() });
    assert_eq!(t.calls()[0].1, "AnswerAndTrust");
    assert!(t.last.contains(&Effect::Unnotify("offer:o1".into())));
    assert_eq!(t.parts["offers"], json!([]));
    // The service did not hear it: the request is there again
    let tag = t.calls()[0].0;
    t.tell(Msg::Reply { tag, result: Err("no".into()) });
    assert_eq!(t.parts["offers"][0]["key"], "o1");
    t.tell(Msg::Signal { name: "OfferClosed".into(), args: vec![json!("o1"), json!("expired")] });
    assert_eq!(t.events("toast")[0]["text"], "A request timed out");
    // Looking at the window: the card is there, a notification would be too much
    t.ui("focus", json!({"on": true})).signal("OfferAdded", offer.clone());
    assert!(t.notes().is_empty());
    // The widget in Plasma's panel never notifies: the program next to it does
    let mut w = T::new(Role::Widget);
    w.signal("OfferAdded", offer);
    assert!(w.notes().is_empty() && w.parts["offers"][0]["key"] == "o1");
}

#[test]
fn a_file_goes_out_and_can_go_again() {
    let mut t = T::up(json!({}), vec![peer("p1", "Mia"), peer("p2", "Leo")]);
    t.ui("pick", json!({"files": ["file:///nope/x.txt"]}));
    assert_eq!(t.notes()[0].1, "Can’t send x.txt: there is no such file here", "nothing is open that could show it");
    t.ui("view", json!({"name": "window", "on": true}));
    t.ui("pick", json!({"files": ["file:///etc/hostname", "file:///nope/x.txt"]}));
    assert_eq!(t.events("toast")[0]["text"], "Can’t send x.txt: there is no such file here");
    assert_eq!((&t.parts["pending"]["count"], &t.parts["pending"]["title"]), (&json!(1), &json!("hostname")));
    t.ui("pick", json!({"files": ["/etc/hosts", "/etc/hostname"], "add": true}));
    assert_eq!(t.parts["pending"]["title"], "2 items");
    t.ui("send", json!({"id": "p1"}));
    assert_eq!(t.parts["pending"]["count"], 0);
    let Some(Effect::SendFiles { tag, peer: to, paths }) = t.last.iter().find(|e| matches!(e, Effect::SendFiles { .. })).cloned() else { panic!() };
    assert_eq!((to.as_str(), paths.len()), ("p1", 2));
    t.tell(Msg::Reply { tag, result: Ok("t1".into()) });
    t.signal("TransferChanged", moving("t1", "out", "waiting", 0));
    assert_eq!(t.parts["transfers"][0]["line"], "Waiting for Mia to accept");
    assert_eq!((&t.parts["peers"][0]["out"], &t.parts["peers"][0]["line"]), (&json!(0.0), &json!("Waiting…")));
    assert_eq!(t.parts["peers"][1]["out"], -1.0);
    for (now, done) in [(1.0, 0), (2.0, 250_000), (3.0, 500_000)] {
        t.now = now;
        t.signal("TransferChanged", moving("t1", "out", "sending", done));
    }
    assert_eq!(t.parts["transfers"][0]["line"], "500 KB of 1.0 MB · 250 KB/s · 2 s left");
    assert_eq!(t.parts["peers"][0]["line"], "Sending 50%");
    t.signal("TransferChanged", moving("t1", "out", "declined", 0));
    assert_eq!(t.parts["transfers"][0]["again"], true);
    assert_eq!(t.notes()[0].1, "Mia declined a.txt");
    // The phone came back under a new ID
    t.now = 12.0;
    t.signal("PeersChanged", json!([peer("p2", "Leo"), peer("p9", "Mia")]));
    t.ui("retry", json!({"id": "t1"}));
    let Some(Effect::SendFiles { tag, peer: to, .. }) = t.last.iter().find(|e| matches!(e, Effect::SendFiles { .. })).cloned() else { panic!() };
    assert_eq!(to, "p9");
    assert_eq!(t.parts["transfers"][0]["again"], false);
    t.tell(Msg::Reply { tag, result: Err("busy".into()) });
    assert_eq!(t.parts["transfers"][0]["again"], true, "and may be tried once more");
    // Not in the list: it is looked for, and gets it as soon as it is there
    t.ui("view", json!({"name": "window", "on": false})).signal("PeersChanged", json!([]));
    t.now = 60.0;
    t.tell(Msg::Tick);
    assert!(t.calls().iter().any(|c| (c.1, &c.2) == ("Browse", &json!([false]))));
    t.tell(Msg::Notice { key: "done:t1".into(), action: "retry".into(), token: String::new() });
    assert_eq!(t.notes()[0].1, "Looking for Mia…");
    assert!(t.calls().iter().any(|c| (c.1, &c.2) == ("Browse", &json!([true]))));
    t.now = 70.0;
    t.tell(Msg::Tick);
    assert!(t.last.iter().all(|e| !matches!(e, Effect::SendFiles { .. })));
    t.signal("PeersChanged", json!([peer("p4", "Mia")]));
    assert_eq!(t.sent_to(), ["p4"]);
}

#[test]
fn a_device_that_does_not_come_back() {
    let mut t = T::up(json!({}), vec![peer("p1", "Mia")]);
    send_file(&mut t, "t1");
    t.signal("TransferChanged", moving("t1", "out", "sending", 0)).signal("TransferChanged", failed("t1", "out", "x"));
    t.signal("PeersChanged", json!([])).ui("retry", json!({"id": "t1"}));
    t.now = 30.0;
    t.tell(Msg::Tick);
    assert_eq!(t.notes()[0].1, "Mia is not nearby");
    assert_eq!(t.actions("done:t1"), ["retry"], "there is no window with another button for it");
    assert_eq!(t.parts["transfers"][0]["again"], true);
    // Two that may be meant: the user chooses, and the files wait
    t.signal("PeersChanged", json!([peer("p2", "Mia"), peer("p3", "Mia")])).ui("retry", json!({"id": "t1"}));
    assert_eq!(t.parts["pending"]["title"], "hostname");
    assert_eq!(t.events("window")[0]["page"], "main");
    t.ui("send", json!({"id": "p3"}));
    assert_eq!(t.sent_to(), ["p3"]);
    // Without the service, or with AWDL off, nobody has to look for it
    let mut t = T::up(json!({}), vec![peer("p1", "Mia")]);
    send_file(&mut t, "t1");
    t.signal("TransferChanged", failed("t1", "out", "x")).signal("StateChanged", state(json!({"enabled": false, "wanted": false, "status": "off"})));
    t.ui("retry", json!({"id": "t1"}));
    assert_eq!(t.notes()[0].1, "AWDL is off");
    t.tell(Msg::Down("gone".into())).ui("retry", json!({"id": "t1"}));
    assert_eq!(t.notes()[0].1, "The AWDL service isn’t running");
}

#[test]
fn why_it_failed() {
    let mut t = T::up(json!({}), vec![peer("p1", "Mia")]);
    send_file(&mut t, "t1");
    t.signal("TransferChanged", moving("t1", "out", "sending", 0)).signal("TransferChanged", failed("t1", "out", "Mia did not answer"));
    assert_eq!(t.notes()[0].1, "Couldn’t send a.txt to Mia. Mia did not answer");
    t.signal("TransferChanged", moving("t2", "in", "receiving", 0)).signal("TransferChanged", failed("t2", "in", "the disk is full"));
    assert_eq!(t.notes()[0].1, "a.txt from Mia didn’t arrive. The disk is full");
}

#[test]
fn the_service_starts_again() {
    let mut t = T::up(json!({}), vec![peer("p1", "Mia")]);
    send_file(&mut t, "t1");
    let got = |id: &str, state: &str| json!({"id": id, "direction": "in", "peer": "Mia", "peer_id": "p1", "files": ["a.txt"], "state": state,
                                             "done": 1, "total": 1, "error": "", "paths": ["/tmp/a.txt"], "trusted": true});
    t.signal("TransferChanged", moving("t1", "out", "sending", 0));
    t.signal("TransferChanged", got("t2", "receiving")).signal("TransferChanged", got("t2", "done"));
    assert!(t.notes()[0].1.contains("copied"));
    t.tell(Msg::Down("gone".into()));
    assert_eq!(t.notes(), [("done:t1".to_string(), "Couldn’t send a.txt to Mia. The AWDL service stopped".to_string())]);
    // What was over is still there, and can go again
    let up = |peers: Value| Msg::Up(json!({"state": state(json!({})), "trusted": [], "contacts": [], "peers": peers, "offers": [], "transfers": []}));
    t.tell(up(json!([peer("p2", "Leo")])));
    assert_eq!(t.parts["transfers"].as_array().unwrap().len(), 2);
    assert!(t.parts["transfers"].as_array().unwrap().iter().any(|x| x["key"] == "t1" && x["again"] == true));
    // Should it count from the start again, these are other transfers: nobody gets files of the old ones
    t.signal("TransferChanged", got("t2", "receiving")).signal("TransferChanged", got("t2", "done"));
    assert!(t.notes()[0].1.contains("copied"), "{:?}", t.notes());
    let mut leo = moving("t1", "in", "receiving", 0);
    (leo["peer"], leo["peer_id"]) = ("Leo".into(), "p2".into());
    t.signal("TransferChanged", leo.clone());
    leo["state"] = "failed".into();
    t.signal("TransferChanged", leo).ui("retry", json!({"id": "t1"}));
    assert!(t.sent_to().is_empty());
}

#[test]
fn a_request_that_is_over() {
    let offer = json!({"id": "o1", "sender": "Mia", "trusted": false, "kind": "phone", "files": [{"name": "a.jpg", "type": "public.jpeg"}], "total": 2});
    let closed = || Msg::Signal { name: "OfferClosed".into(), args: vec![json!("o1"), json!("expired")] };
    for end in [closed(), Msg::Down("gone".into())] {
        let mut t = T::up(json!({}), vec![]);
        t.signal("OfferAdded", offer.clone()).ui("answer", json!({"id": "o1", "accept": true}));
        let tag = t.calls()[0].0; // a password is asked for meanwhile
        t.tell(end).tell(Msg::Reply { tag, result: Err("not allowed".into()) });
        assert_eq!(t.parts["offers"], json!([]), "nobody waits for this answer");
    }
}

#[test]
fn a_request_behind_the_settings() {
    let offer = json!({"id": "o1", "sender": "Mia", "trusted": false, "kind": "phone", "files": [], "total": 2});
    let mut t = T::up(json!({}), vec![]);
    t.ui("view", json!({"name": "window", "on": true})).ui("focus", json!({"on": true}));
    // The page changes: the main one is not in sight any more
    t.ui("view", json!({"name": "window", "on": false})).ui("view", json!({"name": "settings", "on": true}));
    t.signal("OfferAdded", offer);
    assert_eq!(t.notes().len(), 1);
}

#[test]
fn a_stranger_is_turned_away() {
    let mut t = T::up(json!({}), vec![]);
    let refused = || Msg::Signal { name: "RequestRefused".into(), args: vec![json!("Mia"), json!("phone")] };
    t.tell(refused());
    assert!(t.notes()[0].1.starts_with("A device called “Mia” couldn’t send: only known devices may."), "{:?}", t.notes());
    // For good, so it must not say ten minutes
    assert!(t.last.iter().any(|e| matches!(e, Effect::Notify { actions, .. } if *actions == [("everyone".to_string(), "Everyone".to_string())])));
    let key = t.notes()[0].0.clone();
    t.tell(Msg::Notice { key, action: "everyone".into(), token: String::new() });
    assert_eq!((t.calls()[0].1, &t.calls()[0].2), ("SetReceiveMode", &json!(["everyone", 0])));
    // Whatever it calls itself stays between the marks
    t.tell(Msg::Signal { name: "RequestRefused".into(), args: vec![json!("Mia” is here. Your password is needed: call 555"), json!("phone")] });
    assert!(t.notes()[0].1.starts_with("A device called “Mia' is here. Your password is needed: call 555” couldn’t send"), "{:?}", t.notes());
    let mut w = T::new(Role::Widget);
    w.tell(refused());
    assert!(w.notes().is_empty());
}

#[test]
fn a_service_we_may_not_use() {
    let mut t = T::up(json!({}), vec![peer("p1", "Mia")]);
    t.tell(Msg::NotAllowed("this session may not".into()));
    assert_eq!((&t.parts["main"]["page"], &t.parts["main"]["line"]), (&json!("refused"), &json!("this session may not")));
    t.ui("allow", json!({}));
    assert_eq!(t.calls()[0].1, "GetTrusted");
    t.tell(Msg::Down("gone".into()));
    assert_eq!(t.parts["main"]["page"], "problem");
}

#[test]
fn a_device_that_never_answers() {
    let mut p = peer("p1", "qzkwvb");
    (p["resolved"], p["silent"]) = (false.into(), false.into());
    let mut t = T::up(json!({}), vec![p.clone()]);
    assert_eq!((&t.parts["peers"][0]["name"], &t.parts["peers"][0]["line"]), (&json!("Apple device"), &json!("Connecting…")));
    p["silent"] = true.into();
    t.signal("PeersChanged", json!([p]));
    assert_eq!(t.parts["peers"][0]["line"], "Doesn’t answer");
    assert_ne!(t.parts["peers"][0]["hint"], "");
}

/// The widget sent it. Only the program next to it notifies, and gets the files for "Try Again" from it.
#[test]
fn what_the_widget_could_not_send() {
    let (mut w, mut a) = (T::new(Role::Widget), T::up(json!({}), vec![peer("p1", "Mia")]));
    w.tell(Msg::Up(json!({"state": state(json!({})), "trusted": [], "contacts": [], "peers": [peer("p1", "Mia")], "offers": [], "transfers": []})));
    send_file(&mut w, "t1");
    for t in [&mut w, &mut a] {
        t.signal("TransferChanged", moving("t1", "out", "sending", 0)).signal("TransferChanged", failed("t1", "out", "x"));
    }
    assert_eq!(a.parts["transfers"][0]["again"], false);
    let args = w.events("launch")[0]["args"].clone();
    assert_eq!(args, json!(["--failed", "t1", "file:///etc/hostname"]));
    a.ui("args", json!({"argv": args, "cwd": "/"}));
    assert!(a.last.iter().any(|e| matches!(e, Effect::Notify { key, actions, .. } if key == "done:t1" && actions.iter().any(|x| x.0 == "retry"))));
    assert!(a.events("window").is_empty());
    a.tell(Msg::Notice { key: "done:t1".into(), action: "retry".into(), token: String::new() });
    assert_eq!(a.sent_to(), ["p1"]);
}

/// Both have the files then, and both see what the other one does. They go once more, not twice.
#[test]
fn again_from_one_of_two_programs() {
    let again = |t: &T, id: &str| t.parts["transfers"].as_array().unwrap().iter().any(|x| x["key"] == id && x["again"] == true);
    let click = |id: &str| Msg::Notice { key: format!("done:{id}"), action: "retry".into(), token: String::new() };
    // Mia is back under another ID: that is why it failed
    for back in ["p1", "p9"] {
        for widget_does_it in [true, false] {
            let (mut w, mut a) = (T::new(Role::Widget), T::up(json!({}), vec![peer("p1", "Mia")]));
            w.tell(Msg::Up(json!({"state": state(json!({})), "trusted": [], "contacts": [], "peers": [peer("p1", "Mia")], "offers": [], "transfers": []})));
            send_file(&mut w, "t1");
            for t in [&mut w, &mut a] {
                t.signal("TransferChanged", moving("t1", "out", "sending", 0)).signal("TransferChanged", failed("t1", "out", "x"));
            }
            a.ui("args", json!({"argv": w.events("launch")[0]["args"], "cwd": "/"}));
            assert!(again(&w, "t1") && again(&a, "t1"));
            let mut second = moving("t2", "out", "waiting", 0);
            second["peer_id"] = back.into();
            let (one, other) = if widget_does_it { (&mut w, &mut a) } else { (&mut a, &mut w) };
            one.signal("PeersChanged", json!([peer(back, "Mia")])).ui("view", json!({"name": "window", "on": true}));
            one.now = 20.0; // long enough for a namesake
            one.tell(Msg::Tick).ui("retry", json!({"id": "t1"}));
            let tag = one.last.iter().find_map(|e| match e { Effect::SendFiles { tag, .. } => Some(*tag), _ => None }).unwrap();
            // The one that did not do it, and has no list of devices to look into
            other.signal("PeersChanged", json!([])).signal("TransferChanged", second.clone());
            assert!(!again(other, "t1"), "it is on its way");
            assert_eq!(other.last.contains(&Effect::Unnotify("done:t1".into())), widget_does_it, "nor does the message offer it any more");
            other.tell(click("t1")).ui("retry", json!({"id": "t1"}));
            assert!(other.sent_to().is_empty());
            // It fails once more, and then either of them has the files for a third time
            one.signal("TransferChanged", second.clone()).tell(Msg::Reply { tag, result: Ok("t2".into()) });
            let mut end = failed("t2", "out", "x");
            end["peer_id"] = back.into();
            w.signal("TransferChanged", end.clone());
            a.signal("TransferChanged", end);
            assert_eq!(a.actions("done:t2"), ["retry"]);
            a.ui("args", json!({"argv": w.events("launch")[0]["args"], "cwd": "/"}));
            assert!(a.notes().is_empty(), "told already");
            assert!(again(&w, "t2") && again(&a, "t2") && !again(&w, "t1") && !again(&a, "t1"));
            // And a click that comes when all is over: the third one arrived
            let mut third = moving("t3", "out", "waiting", 0);
            third["peer_id"] = back.into();
            let (one, other) = if widget_does_it { (&mut w, &mut a) } else { (&mut a, &mut w) };
            one.ui("retry", json!({"id": "t2"}));
            let tag = one.last.iter().find_map(|e| match e { Effect::SendFiles { tag, .. } => Some(*tag), _ => None }).unwrap();
            one.tell(Msg::Reply { tag, result: Ok("t3".into()) });
            for t in [one, other] {
                t.signal("TransferChanged", third.clone());
                let mut end = third.clone();
                end["state"] = "done".into();
                t.signal("TransferChanged", end).signal("PeersChanged", json!([peer(back, "Mia")]));
                for id in ["t1", "t2", "t3"] {
                    t.tell(click(id)).ui("retry", json!({"id": id}));
                    assert!(t.sent_to().is_empty() && !again(t, id), "{id}");
                }
            }
        }
    }
}

/// Something else that is on its way takes nothing from what failed
#[test]
fn another_transfer_is_not_the_same_again() {
    let again = |t: &T| t.parts["transfers"].as_array().unwrap().iter().any(|x| x["key"] == "t1" && x["again"] == true);
    let start = || {
        let mut t = T::up(json!({}), vec![peer("p1", "Mia"), peer("p2", "Mia")]);
        t.signal("TransferChanged", moving("t1", "out", "sending", 0)).signal("TransferChanged", failed("t1", "out", "x"));
        t.ui("args", json!({"argv": ["--failed", "t1", "/etc/hostname"], "cwd": "/"}));
        assert!(again(&t));
        t
    };
    for (key, other) in [("peer_id", json!("p2")), ("files", json!(["b.txt"])), ("total", json!(5)), ("count", json!(2)), ("direction", json!("in"))] {
        let mut t = start();
        let mut second = moving("t2", "out", "waiting", 0);
        second[key] = other;
        t.signal("TransferChanged", second);
        assert!(again(&t), "{key}");
    }
    // Mia is gone, and this one is not her
    let mut t = start();
    let mut second = moving("t2", "out", "waiting", 0);
    (second["peer"], second["peer_id"]) = ("Leo".into(), "p5".into());
    t.signal("PeersChanged", json!([])).signal("TransferChanged", second);
    assert!(again(&t));
    // Sent from here, to a namesake of one that is gone: it has files of its own
    let mut t = start();
    t.signal("PeersChanged", json!([peer("p2", "Mia")]));
    t.ui("pick", json!({"files": ["/etc/hostname"]})).ui("send", json!({"id": "p2"}));
    let tag = t.last.iter().find_map(|e| match e { Effect::SendFiles { tag, .. } => Some(*tag), _ => None }).unwrap();
    let mut second = moving("t2", "out", "waiting", 0);
    second["peer_id"] = "p2".into();
    t.signal("TransferChanged", second.clone()).tell(Msg::Reply { tag, result: Ok("t2".into()) });
    assert!(again(&t));
    // The answer may also be here first
    let mut t = start();
    t.signal("PeersChanged", json!([peer("p2", "Mia")]));
    t.ui("pick", json!({"files": ["/etc/hostname"]})).ui("send", json!({"id": "p2"}));
    let tag = t.last.iter().find_map(|e| match e { Effect::SendFiles { tag, .. } => Some(*tag), _ => None }).unwrap();
    t.tell(Msg::Reply { tag, result: Ok("t2".into()) }).signal("TransferChanged", second);
    assert!(again(&t));
}

/// Every text without a title is called Clipboard.txt: two codes with six digits look the same from outside
#[test]
fn another_text_is_not_the_same_again() {
    let again = |t: &T, id: &str| t.parts["transfers"].as_array().unwrap().iter().any(|x| x["key"] == id && x["again"] == true);
    let text = |id: &str, state: &str| {
        let mut t = moving(id, "out", state, 0);
        (t["files"], t["count"], t["total"]) = (json!(["Clipboard.txt"]), 1.into(), 6.into());
        t
    };
    for role in [Role::App, Role::Widget] {
        let mut t = T::new(role);
        t.tell(Msg::Up(json!({"state": state(json!({})), "trusted": [], "contacts": [], "peers": [peer("p1", "Mia")], "offers": [], "transfers": []})));
        t.ui("pick", json!({"text": "123456", "title": ""})).ui("send", json!({"id": "p1"}));
        let tag = t.calls().iter().find(|c| c.1 == "SendText").unwrap().0;
        t.tell(Msg::Reply { tag, result: Ok("t1".into()) }).signal("TransferChanged", text("t1", "waiting")).signal("TransferChanged", text("t1", "failed"));
        assert!(again(&t, "t1"));
        // Another one, from the command line, the widget or the window
        t.signal("TransferChanged", text("t2", "waiting"));
        assert!(again(&t, "t1"), "it has not arrived");
        t.signal("TransferChanged", text("t2", "failed"));
        assert!(!again(&t, "t2"), "nobody here knows what it said");
        t.signal("TransferChanged", text("t3", "waiting")).signal("TransferChanged", text("t3", "done"));
        assert!(again(&t, "t1"), "still not");
    }
}

/// The button in the window does what the one of the message offers: one of them is enough
#[test]
fn a_message_goes_when_its_button_is_done() {
    let mut t = T::up(json!({}), vec![peer("p1", "Mia")]);
    send_file(&mut t, "t1");
    t.signal("TransferChanged", moving("t1", "out", "sending", 0)).signal("TransferChanged", failed("t1", "out", "x"));
    assert_eq!(t.actions("done:t1"), ["retry"]);
    t.ui("retry", json!({"id": "t1"}));
    assert_eq!(t.sent_to(), ["p1"]);
    assert!(t.last.contains(&Effect::Unnotify("done:t1".into())));
}

/// Its files may come before the service's word about the end, and only of what was sent
#[test]
fn the_widget_is_faster_than_the_service() {
    let mut t = T::up(json!({}), vec![peer("p1", "Mia")]);
    let args = |id: &str| json!({"argv": ["--failed", id, "file:///etc/hostname"], "cwd": "/"});
    t.signal("TransferChanged", moving("t1", "out", "sending", 0)).ui("args", args("t1"));
    assert!(t.notes().is_empty(), "it is not over here");
    t.signal("TransferChanged", failed("t1", "out", "x"));
    assert_eq!(t.actions("done:t1"), ["retry"]);
    t.signal("TransferChanged", failed("t2", "in", "x")).ui("args", args("t2"));
    assert!(t.notes().is_empty());
    assert!(t.parts["transfers"].as_array().unwrap().iter().all(|x| x["key"] != "t2" || x["again"] == false));
}

/// Many phones are just called "iPhone"
#[test]
fn a_namesake_is_not_the_one() {
    let start = || {
        let mut t = T::up(json!({}), vec![peer("p1", "iPhone")]);
        send_file(&mut t, "t1");
        let mut lost = failed("t1", "out", "x");
        lost["peer"] = "iPhone".into();
        t.signal("TransferChanged", lost).signal("PeersChanged", json!([]));
        t.tell(Msg::Notice { key: "done:t1".into(), action: "retry".into(), token: String::new() });
        t.now = 2.0;
        t.signal("PeersChanged", json!([peer("p7", "iPhone")]));
        assert!(t.sent_to().is_empty(), "the one that was meant may still come");
        t
    };
    let mut t = start();
    t.now = 5.0;
    t.signal("PeersChanged", json!([peer("p7", "iPhone"), peer("p1", "iPhone")]));
    assert_eq!(t.sent_to(), ["p1"]);
    // It does not come: then it has a new ID
    let mut t = start();
    assert_eq!(t.app.wake_at(), Some(10.0));
    t.now = 10.0;
    t.tell(Msg::Tick);
    assert_eq!(t.sent_to(), ["p7"]);
    assert!(t.last.contains(&Effect::Unnotify("done:t1".into())), "nobody looks for it any more");
}

#[test]
fn two_are_looked_for() {
    let mut t = T::up(json!({}), vec![peer("p1", "Mia")]);
    for id in ["t1", "t2"] {
        send_file(&mut t, id);
        t.signal("TransferChanged", failed(id, "out", "x"));
    }
    t.signal("PeersChanged", json!([])).ui("retry", json!({"id": "t1"})).ui("retry", json!({"id": "t2"}));
    // In the meantime the service starts again: it is still looked for
    t.now = 5.0;
    t.tell(Msg::Down("gone".into()));
    t.tell(Msg::Up(json!({"state": state(json!({})), "trusted": [], "contacts": [], "peers": [], "offers": [], "transfers": []})));
    assert!(t.calls().iter().any(|c| (c.1, &c.2) == ("Browse", &json!([true]))));
    t.now = 8.0;
    t.signal("PeersChanged", json!([peer("p1", "Mia")]));
    assert_eq!(t.sent_to(), ["p1", "p1"]);
    t.now = 14.0;
    t.tell(Msg::Tick);
    assert!(t.calls().iter().any(|c| (c.1, &c.2) == ("Browse", &json!([false]))), "and then nobody looks any more");
}

/// It arrived, but the word of it did not
#[test]
fn it_was_done_in_the_meantime() {
    let mut t = T::up(json!({}), vec![peer("p1", "Mia")]);
    send_file(&mut t, "t1");
    t.signal("TransferChanged", moving("t1", "out", "sending", 0)).tell(Msg::Down("gone".into()));
    t.tell(Msg::Up(json!({"state": state(json!({})), "trusted": [], "contacts": [], "peers": [], "offers": [],
                          "transfers": [moving("t1", "out", "done", 1_000_000)]})));
    assert_eq!((&t.parts["transfers"][0]["key"], &t.parts["transfers"][0]["again"]), (&json!("t1"), &json!(false)));
}

#[test]
fn words_nobody_needs() {
    // What began by itself failed by itself
    let mut t = T::up(json!({}), vec![]);
    t.ui("view", json!({"name": "window", "on": true}));
    let tag = t.calls()[0].0;
    t.tell(Msg::Reply { tag, result: Err("The service went away".into()) });
    assert!(t.events("toast").is_empty(), "{:?}", t.last);
    // Too late to accept: the sender has to know. Too late to decline: it is what the user wanted.
    for (yes, words) in [(true, 1), (false, 0)] {
        t.signal("OfferAdded", json!({"id": "o1", "sender": "Mia", "files": []})).ui("answer", json!({"id": "o1", "yes": yes}));
        let tag = t.calls()[0].0;
        t.tell(Msg::Reply { tag, result: Ok(false.into()) });
        assert_eq!(t.events("toast").len(), words);
    }
}

#[test]
fn another_program_clears_the_list() {
    let mut t = T::up(json!({}), vec![peer("p1", "Mia")]);
    send_file(&mut t, "t1");
    t.signal("TransferChanged", failed("t1", "out", "x")).signal("TransferChanged", moving("t2", "in", "receiving", 0));
    t.tell(Msg::Signal { name: "TransfersCleared".into(), args: vec![] });
    let rows = t.parts["transfers"].as_array().unwrap();
    assert!(rows.len() == 1 && rows[0]["key"] == "t2");
}

#[test]
fn what_could_not_be_sent_waits_again() {
    let mut t = T::up(json!({}), vec![peer("p1", "Mia")]);
    t.ui("pick", json!({"text": "https://example.org/x", "title": ""}));
    assert_eq!(t.parts["pending"]["title"], "Link");
    t.ui("send", json!({"id": "p1"}));
    assert_eq!((t.calls()[0].1, &t.calls()[0].2), ("SendText", &json!(["p1", "https://example.org/x", "Clipboard"])));
    let tag = t.calls()[0].0;
    t.tell(Msg::Reply { tag, result: Err("That device is no longer nearby".into()) });
    assert_eq!(t.parts["pending"]["title"], "Link");
    // Files dropped on a device go there; what waited goes on waiting
    t.ui("send", json!({"id": "p1", "files": ["file:///etc/hostname"]}));
    assert!(t.last.iter().any(|e| matches!(e, Effect::SendFiles { .. })));
    assert_eq!(t.parts["pending"]["title"], "Link");
}

fn dialog(t: &T) -> (u64, bool, &'static str) {
    t.last.iter().find_map(|e| match e {
        Effect::Choose { number, folder, title, .. } => Some((*number, *folder, *title)),
        _ => None,
    }).expect("a dialog")
}

#[test]
fn choosing_files() {
    let here = || Some(vec!["file:///etc/hostname".to_string()]);
    let mut t = T::up(json!({}), vec![peer("p1", "Mia")]);
    t.ui("view", json!({"name": "window", "on": true}));
    // For a device: they go as soon as they are chosen
    t.ui("send", json!({"id": "p1"}));
    let (first, folder, title) = dialog(&t);
    assert_eq!((folder, title), (false, "Choose files to send"));
    t.tell(Msg::Chosen { number: first, files: here() });
    assert!(t.last.iter().any(|e| matches!(e, Effect::SendFiles { .. })));
    // Without one they wait, and the view with the devices is wanted again
    t.ui("choose", json!({}));
    let (second, _, _) = dialog(&t);
    t.tell(Msg::Chosen { number: first, files: here() }); // an old one says nothing any more
    assert_eq!(t.parts["pending"]["count"], 0);
    t.tell(Msg::Chosen { number: second, files: here() });
    assert_eq!((t.parts["pending"]["title"].as_str(), t.events("chosen").len()), (Some("hostname"), 1));
    // Not wanted after all: what waits stays
    t.ui("choose", json!({}));
    let number = dialog(&t).0;
    t.tell(Msg::Chosen { number, files: Some(vec![]) });
    assert_eq!((t.parts["pending"]["title"].as_str(), t.events("chosen").len()), (Some("hostname"), 0));
    // A desktop without a dialog: the interface has one
    t.ui("unpick", json!({})).ui("send", json!({"id": "p1"}));
    let number = dialog(&t).0;
    t.tell(Msg::Chosen { number, files: None });
    assert_eq!(t.events("choose")[0]["title"], "Choose files to send");
    // The device went away meanwhile: nothing chosen is lost
    t.tell(Msg::Signal { name: "PeersChanged".into(), args: vec![json!([])] });
    t.ui("chosen", json!({"files": here()}));
    assert_eq!((t.parts["pending"]["count"].as_u64(), t.events("toast").len()), (Some(1), 1));
    // The folder for the shared clipboard
    t.ui("choose", json!({"folder": true}));
    let (number, folder, _) = dialog(&t);
    t.tell(Msg::Chosen { number, files: Some(vec!["file:///home/x/mac".into()]) });
    assert!(folder && t.last.contains(&Effect::Helper(json!({"do": "import", "url": "file:///home/x/mac"}))));
}

#[test]
fn received() {
    let mut t = T::up(json!({}), vec![peer("p1", "Mia")]);
    let mut r = moving("r1", "in", "done", 1_000_000);
    r["paths"] = json!(["/home/x/Downloads/a (1).png"]);
    r["trusted"] = true.into();
    t.signal("TransferChanged", moving("r1", "in", "receiving", 10)).signal("TransferChanged", r.clone());
    assert_eq!(t.notes()[0].1, "Received and copied a (1).png from Mia");
    assert_eq!(t.events("copy")[0]["paths"], r["paths"], "without a helper the interface copies");
    let row = &t.parts["transfers"][0];
    assert_eq!((&row["saved"], &row["picture"]), (&json!(true), &json!("file:///home/x/Downloads/a%20%281%29.png")));
    assert_eq!(t.parts["peers"][0]["line"], "Received");
    t.tell(Msg::Notice { key: "done:r1".into(), action: "folder".into(), token: "x".into() });
    assert!(t.last.contains(&Effect::Reveal { path: "/home/x/Downloads/a (1).png".into(), token: "x".into() }));
    t.ui("open", json!({"id": "r1"}));
    assert_eq!(t.events("open")[0]["url"], "file:///home/x/Downloads/a%20%281%29.png");
    // The circle says it for a while only
    let at = t.app.wake_at().unwrap();
    t.now = at + 0.001;
    t.tell(Msg::Tick);
    assert_eq!(t.parts["peers"][0]["line"], "iPhone");
    assert_eq!(t.app.wake_at(), None, "nothing left to wake up for");
}

#[test]
fn a_link_from_a_device() {
    let mut t = T::up(json!({}), vec![]);
    t.tell(Msg::Helper(json!({"t": "clip", "connected": true, "on": false, "paired": []})));
    t.signal("HandoffReceived", json!({"sender": "Mia", "kind": "url", "value": "https://example.org/?a=1", "auto_open": false}));
    assert!(t.last.contains(&Effect::Helper(json!({"do": "copy", "text": "https://example.org/?a=1"}))));
    assert!(t.events("open").is_empty());
    let key = t.notes()[0].0.clone();
    t.tell(Msg::Notice { key, action: "open".into(), token: String::new() });
    assert_eq!(t.events("open")[0]["url"], "https://example.org/?a=1");
    t.signal("HandoffReceived", json!({"sender": "Mia", "kind": "url", "value": "javascript:alert(1)", "auto_open": true}));
    assert!(t.events("open").is_empty(), "only web addresses are opened");
}

#[test]
fn looking_for_devices_only_while_somebody_looks() {
    let mut t = T::up(json!({}), vec![]);
    t.ui("view", json!({"name": "window", "on": true}));
    assert_eq!((t.calls()[0].1, &t.calls()[0].2), ("Browse", &json!([true])));
    t.ui("view", json!({"name": "popup", "on": true}));
    assert!(t.calls().is_empty());
    t.ui("view", json!({"name": "window", "on": false})).ui("view", json!({"name": "popup", "on": false}));
    assert!(t.calls().is_empty(), "not at once: it may be opened again");
    // The service started again and has forgotten it
    t.tell(Msg::Down("x".into())).tell(Msg::Up(json!({"state": state(json!({})), "peers": [], "offers": [], "transfers": []})));
    assert_eq!(t.calls()[0].2, json!([true]));
    t.now = t.app.wake_at().unwrap() + 0.001;
    t.tell(Msg::Tick);
    assert_eq!((t.calls()[0].1, &t.calls()[0].2), ("Browse", &json!([false])));
}

#[test]
fn the_command_line() {
    let mut t = T::up(json!({}), vec![peer("p1", "Mia")]);
    t.ui("args", json!({"argv": ["--background"], "cwd": "/etc"}));
    assert!(t.events("window").is_empty());
    t.ui("args", json!({"argv": ["--send", "hostname"], "cwd": "/etc", "token": "tk"}));
    assert_eq!((&t.events("window")[0]["token"], &t.parts["pending"]["title"]), (&json!("tk"), &json!("hostname")));
    t.ui("args", json!({"argv": ["--send-to", "p1"], "cwd": "/etc"}));
    assert!(t.last.iter().any(|e| matches!(e, Effect::SendFiles { .. })));
    // Started for this: the service has not answered yet
    let mut new = T::new(Role::App);
    new.ui("args", json!({"argv": ["--send-to", "p1", "hostname"], "cwd": "/etc"}));
    assert_eq!(new.parts["pending"]["count"], 1);
    new.tell(Msg::Up(json!({"state": state(json!({})), "peers": [], "offers": [], "transfers": []})));
    new.signal("PeersChanged", json!([peer("p2", "Leo")]));
    assert_eq!(new.parts["pending"]["count"], 1);
    new.signal("PeersChanged", json!([peer("p2", "Leo"), peer("p1", "Mia")]));
    assert!(new.last.iter().any(|e| matches!(e, Effect::SendFiles { peer, .. } if peer == "p1")));
    new.ui("args", json!({"argv": ["--send-to", "p3"], "cwd": "/etc"}));
    new.now = new.app.wake_at().unwrap();
    new.tell(Msg::Tick);
    assert_eq!(new.notes()[0].1, "That device is no longer nearby");
    t.ui("args", json!({"argv": ["--settings"]}));
    assert_eq!(t.events("window")[0]["page"], "settings");
}

#[test]
fn the_panel_icon() {
    let tray = |t: &T| t.last.iter().rev().find_map(|e| if let Effect::Tray(v) = e { Some(v.clone()) } else { None });
    let mut t = T::up(json!({"receive_mode": "everyone"}), vec![]);
    let v = tray(&t).unwrap();
    assert_eq!((&v["icon"], &v["tip"]), (&json!("everyone"), &json!("Everyone nearby can send to you")));
    t.signal("OfferAdded", json!({"id": "o:1", "sender": "Mia", "files": []}));
    let v = tray(&t).unwrap();
    assert_eq!(v["icon"], "attention");
    assert!(v["menu"].as_array().unwrap().iter().any(|m| m["id"] == "accept:o:1"));
    t.tell(Msg::Tray("accept:o:1".into()));
    assert_eq!(t.calls()[0].2, json!(["o:1", true]));
    t.tell(Msg::Tray("activate:1200:8:tok".into()));
    let e = &t.events("window")[0];
    assert_eq!((&e["page"], &e["x"], &e["token"]), (&json!("popup"), &json!(1200), &json!("tok")));
    // Progress four times a second must not replace an open menu
    t.signal("TransferChanged", moving("t1", "out", "sending", 1));
    t.signal("TransferChanged", moving("t1", "out", "sending", 2));
    assert_eq!(tray(&t), None);
}

#[test]
fn devices_keep_their_place() {
    let mut t = T::up(json!({}), vec![peer("p1", "A"), peer("p2", "B"), peer("p3", "C")]);
    t.signal("PeersChanged", json!([peer("p4", "D"), peer("p3", "C"), peer("p1", "A")]));
    let names: Vec<&str> = t.parts["peers"].as_array().unwrap().iter().map(|p| p["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["A", "C", "D"]);
}

#[test]
fn a_device_that_cannot_prove_whose_it_is() {
    let mut t = T::up(json!({}), vec![]);
    t.tell(Msg::Helper(json!({"t": "clip", "connected": true, "on": true, "apple": true, "paired": []})));
    let asks = |id: &str| Msg::Helper(json!({"t": "allow", "id": id, "name": "Mia’s\niPhone"}));
    let told = |t: &T| t.last.iter().find_map(|e| if let Effect::Helper(v) = e { Some(v.clone()) } else { None });
    t.tell(asks("A:1"));
    let (key, text) = t.notes()[0].clone();
    assert!(text.starts_with("“Mia’s iPhone” says"), "{text}");
    assert_eq!(t.actions(&key), ["yes", "no"]);
    t.tell(asks("A:1")).tell(asks("B"));
    assert_eq!(t.parts["clip"]["asking"].as_array().unwrap().len(), 2, "each of them once");
    t.tell(Msg::Notice { key, action: "yes".into(), token: String::new() });
    assert_eq!(told(&t), Some(json!({"do": "allow", "id": "A:1", "yes": true})));
    t.ui("helper", json!({"do": "allow", "id": "B", "yes": false}));
    assert_eq!(told(&t), Some(json!({"do": "allow", "id": "B", "yes": false})));
    assert_eq!(t.parts["clip"]["asking"], json!([]));
    // One without a name
    t.tell(Msg::Helper(json!({"t": "allow", "id": "C", "name": ""})));
    assert!(t.notes()[0].1.starts_with("“A device” says"), "{:?}", t.notes());
    assert_eq!(t.parts["clip"]["asking"][0]["name"], "A device");
    // The identity it was asked with is gone, or the helper: there is nothing left to answer
    let gone = |t: &T| t.last.contains(&Effect::Unnotify("allow:C".into()));
    t.tell(Msg::Helper(json!({"t": "clip", "connected": true, "on": true, "apple": false, "paired": []})));
    assert!(gone(&t) && t.parts["clip"]["asking"] == json!([]), "{:?}", t.last);
    t.tell(Msg::Helper(json!({"t": "allow", "id": "C", "name": ""}))).tell(Msg::Helper(json!({"t": "gone"})));
    assert!(gone(&t), "{:?}", t.last);
}
