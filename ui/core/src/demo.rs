// SPDX-License-Identifier: GPL-2.0-only
//! A service that is not there: made-up devices to look at the interface with, on any computer.
//! `--demo` lives on its own; `--demo=NAME` shows one scene that stands still, for pictures.

use crate::app::Msg;
use crate::run::{Service, To, thread};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

enum Ask {
    Call(u64, &'static str, Value),
    Files(u64, String, Vec<PathBuf>),
}

pub struct Demo(Sender<Ask>);

impl Demo {
    pub fn start(scene: &str, to: To) -> Demo {
        let (tx, rx) = channel();
        let scene = scene.to_string();
        thread("awdl-demo", move || World::new(&scene, to).live(rx));
        Demo(tx)
    }
}

impl Service for Demo {
    fn call(&self, tag: u64, method: &'static str, args: &Value) {
        let _ = self.0.send(Ask::Call(tag, method, args.clone()));
    }

    fn send_files(&self, tag: u64, peer: &str, paths: Vec<PathBuf>) {
        let _ = self.0.send(Ask::Files(tag, peer.into(), paths));
    }
}

fn peer(id: &str, name: &str, model: &str, kind: &str) -> Value {
    json!({"id": id, "name": name, "model": model, "kind": kind, "resolved": true, "takes_files": true, "quic": true})
}

fn everyone() -> Vec<Value> {
    vec![
        peer("p1", "Mia’s iPhone", "iPhone17,1", "phone"),
        peer("p2", "Studio", "Mac16,9", "desktop"),
        peer("p3", "Leo’s iPad", "iPad16,3", "tablet"),
        peer("p4", "Kitchen", "MacBookAir15,12", "laptop"),
        peer("p5", "Noor", "iPhone16,2", "phone"),
    ]
}

fn offer(id: &str, trusted: bool) -> Value {
    json!({"id": id, "sender": "Mia’s iPhone", "model": "iPhone17,1", "sender_id": "m", "trusted": trusted, "kind": "phone",
           "files": [{"name": "IMG_2041.heic", "type": "public.heic"}, {"name": "IMG_2042.heic", "type": "public.heic"},
                     {"name": "IMG_2044.heic", "type": "public.heic"}],
           "icon": "", "total": 9_400_000, "expires_in": 60})
}

fn transfer(id: &str, dir: &str, who: (&str, &str), files: &[&str], state: &str, done: u64, total: u64) -> Value {
    let paths: Vec<String> = if dir == "in" && state == "done" {
        files.iter().map(|f| std::env::temp_dir().join(f).to_string_lossy().into()).collect()
    } else {
        vec![]
    };
    json!({"id": id, "direction": dir, "peer": who.1, "peer_id": who.0, "files": files, "state": state, "done": done,
           "total": total, "error": "", "paths": paths, "transport": "h3", "trusted": false})
}

struct World {
    to: To,
    still: bool,
    state: Value,
    peers: Vec<Value>,
    offers: Vec<Value>,
    transfers: Vec<Value>,
    trusted: Vec<Value>,
    count: u32,
}

impl World {
    fn new(scene: &str, to: To) -> World {
        let mut w = World {
            to,
            still: !scene.is_empty(),
            state: json!({"available": true, "wanted": true, "enabled": true, "status": "on", "detail": "", "receive_mode": "contacts",
                          "lasting_mode": "contacts", "until": 0, "name": "Aurora Air", "interface": "awdl0"}),
            peers: if scene.is_empty() { vec![] } else { everyone() },
            offers: vec![],
            transfers: vec![],
            trusted: vec![json!({"id": "t1", "name": "Studio", "model": "Mac16,9", "auto_accept": true}),
                          json!({"id": "t2", "name": "Leo’s iPad", "model": "iPad16,3", "auto_accept": true})],
            count: 0,
        };
        let old = [
            transfer("d1", "in", ("p1", "Mia’s iPhone"), &["Boarding pass.pdf"], "done", 412_000, 412_000),
            transfer("d2", "out", ("p2", "Studio"), &["Mix v4.wav", "Notes.txt"], "done", 184_000_000, 184_000_000),
        ];
        let running = [
            transfer("a1", "out", ("p2", "Studio"), &["Trip.mov"], "sending", 512_000_000, 1_240_000_000),
            transfer("a2", "in", ("p3", "Leo’s iPad"), &["Sketch.png", "Sketch 2.png"], "receiving", 6_100_000, 8_400_000),
        ];
        match scene {
            "main" => w.transfers = old.to_vec(),
            "offer" => (w.offers, w.transfers) = (vec![offer("o1", false)], old.to_vec()),
            "busy" => {
                w.transfers = old.iter().cloned().chain(running).collect();
                w.transfers.push(transfer("f1", "out", ("p5", "Noor"), &["Report.pdf"], "declined", 0, 1_200_000));
                w.state["receive_mode"] = "everyone".into();
                w.state["until"] = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) + 500).into();
            }
            "empty" => w.peers.clear(),
            "off" => (w.state["wanted"], w.state["enabled"], w.state["status"]) = (false.into(), false.into(), "off".into()),
            "starting" => (w.state["enabled"], w.state["status"]) = (false.into(), "starting".into()),
            "error" => {
                (w.state["enabled"], w.state["status"]) = (false.into(), "error".into());
                w.state["detail"] = "AWDL did not start: the Wi-Fi chip did not answer".into();
            }
            _ => {}
        }
        w
    }

    fn signal(&self, name: &str, arg: Value) -> bool {
        self.to.send(Msg::Signal { name: name.into(), args: vec![arg] })
    }

    fn live(mut self, rx: Receiver<Ask>) {
        self.to.send(Msg::Up(json!({"state": self.state, "trusted": self.trusted, "contacts": ["me@example.org"],
                                    "peers": self.peers, "offers": self.offers, "transfers": self.transfers})));
        let begin = Instant::now();
        let mut arrivals = everyone();
        arrivals.reverse();
        let mut offered = false;
        loop {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(Ask::Call(tag, method, args)) => {
                    let result = self.call(method, &args);
                    self.to.send(Msg::Reply { tag, result });
                }
                Ok(Ask::Files(tag, peer, paths)) => {
                    let names: Vec<String> = paths.iter().filter_map(|p| Some(p.file_name()?.to_string_lossy().into())).collect();
                    let bytes = paths.iter().filter_map(|p| p.metadata().ok()).map(|m| m.len()).sum::<u64>().max(48_000_000);
                    let id = self.send(&peer, &names.iter().map(String::as_str).collect::<Vec<_>>(), bytes);
                    self.to.send(Msg::Reply { tag, result: Ok(id.into()) });
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            if self.still {
                continue;
            }
            let on = self.state["enabled"] == true;
            if self.state["status"] == "starting" && self.count % 8 == 7 {
                (self.state["enabled"], self.state["status"]) = (true.into(), "on".into());
                self.signal("StateChanged", self.state.clone());
            }
            self.count += 1;
            let secs = begin.elapsed().as_secs_f32();
            if on && !arrivals.is_empty() && secs > (6 - arrivals.len()) as f32 * 0.7 {
                self.peers.push(arrivals.pop().unwrap());
                self.signal("PeersChanged", self.peers.clone().into());
            }
            if on && !offered && secs > 9.0 {
                offered = true;
                self.offers.push(offer("live", false));
                self.signal("OfferAdded", offer("live", false));
            }
            self.advance();
        }
    }

    fn advance(&mut self) {
        for t in &mut self.transfers {
            let (state, done, total) = (t["state"].as_str().unwrap_or("").to_string(), t["done"].as_u64().unwrap_or(0), t["total"].as_u64().unwrap_or(1));
            match state.as_str() {
                "waiting" if done == 0 && self.count % 6 == 0 => t["state"] = if t["direction"] == "in" { "receiving" } else { "sending" }.into(),
                "sending" | "receiving" => {
                    let next = (done + total / 30 + 1).min(total);
                    t["done"] = next.into();
                    if next == total {
                        t["state"] = "done".into();
                    }
                }
                _ => continue,
            }
            self.to.send(Msg::Signal { name: "TransferChanged".into(), args: vec![t.clone()] });
        }
    }

    fn send(&mut self, peer: &str, files: &[&str], bytes: u64) -> String {
        let id = format!("s{}", self.transfers.len());
        let name = self.peers.iter().find(|p| p["id"] == peer).map_or(String::new(), |p| p["name"].as_str().unwrap_or("").into());
        let t = transfer(&id, "out", (peer, &name), files, "waiting", 0, bytes);
        self.transfers.push(t.clone());
        self.signal("TransferChanged", t);
        id
    }

    fn call(&mut self, method: &str, a: &Value) -> Result<Value, String> {
        match method {
            "SetEnabled" => {
                let on = a[0] == true;
                self.state["wanted"] = on.into();
                self.state["enabled"] = false.into();
                self.state["status"] = if on { "starting" } else { "off" }.into();
                if self.still && on {
                    (self.state["enabled"], self.state["status"]) = (true.into(), "on".into());
                }
                self.count = 0;
                self.signal("StateChanged", self.state.clone());
                self.signal("PeersChanged", if on { self.peers.clone().into() } else { json!([]) });
            }
            "SetReceiveMode" => {
                self.state["receive_mode"] = a[0].clone();
                let secs = a[1].as_u64().unwrap_or(0);
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
                self.state["until"] = if secs > 0 { now + secs } else { 0 }.into();
                self.signal("StateChanged", self.state.clone());
            }
            "SetName" => {
                self.state["name"] = a[0].clone();
                self.signal("StateChanged", self.state.clone());
            }
            "SetContacts" => return Ok(a[0].clone()),
            "Answer" | "AnswerAndTrust" => {
                self.offers.retain(|o| o["id"] != a[0]);
                self.signal("OfferClosed", a[0].clone());
                if a[1] == true {
                    let t = transfer(&format!("r{}", self.transfers.len()), "in", ("p1", "Mia’s iPhone"),
                                     &["IMG_2041.heic", "IMG_2042.heic", "IMG_2044.heic"], "waiting", 0, 9_400_000);
                    self.transfers.push(t.clone());
                    self.signal("TransferChanged", t);
                }
                if method == "AnswerAndTrust" {
                    self.trusted.push(json!({"id": "t3", "name": "Mia’s iPhone", "model": "iPhone17,1", "auto_accept": true}));
                    self.signal("TrustedChanged", self.trusted.clone().into());
                }
            }
            "UntrustDevice" => {
                self.trusted.retain(|t| t["id"] != a[0]);
                self.signal("TrustedChanged", self.trusted.clone().into());
            }
            "ClearFinished" => {
                self.transfers.retain(|t| matches!(t["state"].as_str(), Some("waiting" | "sending" | "receiving")));
                self.to.send(Msg::Signal { name: "TransfersCleared".into(), args: vec![] });
            }
            "SendText" => return Ok(self.send(a[0].as_str().unwrap_or(""), &[a[2].as_str().unwrap_or("Text")], 2_000).into()),
            "Cancel" => {
                if let Some(t) = self.transfers.iter_mut().find(|t| t["id"] == a[0]) {
                    t["state"] = "cancelled".into();
                    let t = t.clone();
                    self.signal("TransferChanged", t);
                }
            }
            _ => {}
        }
        Ok(Value::Null)
    }
}
