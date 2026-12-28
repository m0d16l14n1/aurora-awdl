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

    fn events(&self, kind: &str) -> Vec<Value> {
        self.last.iter().filter_map(|e| match e {
            Effect::Emit(v) if v["t"] == kind => Some(v.clone()),
            _ => None,
        }).collect()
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
    let (tag, method, args) = t.calls()[0].clone();
    assert_eq!((method, args), ("SetReceiveMode", json!(["everyone", 600])));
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
    t.signal("PeersChanged", json!([peer("p2", "Leo"), peer("p9", "Mia")]));
    t.ui("retry", json!({"id": "t1"}));
    let Some(Effect::SendFiles { tag, peer: to, .. }) = t.last.iter().find(|e| matches!(e, Effect::SendFiles { .. })).cloned() else { panic!() };
    assert_eq!(to, "p9");
    assert_eq!(t.parts["transfers"][0]["again"], false);
    t.tell(Msg::Reply { tag, result: Err("busy".into()) });
    assert_eq!(t.parts["transfers"][0]["again"], true, "and may be tried once more");
    t.signal("PeersChanged", json!([]));
    t.ui("retry", json!({"id": "t1"}));
    assert_eq!(t.events("toast")[0]["text"], "Mia is not nearby");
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
