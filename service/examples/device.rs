// SPDX-License-Identifier: GPL-2.0-only
//! For the tests: another device nearby. It is on, everyone may send to it, and it looks for others.
//!
//!     device '{"interface": "awdlb", "dir": "/tmp/peer", "name": "Test iPhone", "model": "iPhone"}'
//!
//! Commands are lines of JSON on standard input, and each is answered with a line, {"ok": ...} or {"error": ...};
//! what happens in between is a line {"event": [name, ...]}. It ends with its input.
//!
//!     {"op": "accept", "accept": true}   what it says to requests: yes (at first), no (false), nothing (null)
//!     {"op": "on", "on": false}          turn it off, or on
//!     {"op": "state"}, "peers", "offers", "transfers"
//!     {"op": "send", "paths": ["/tmp/a.jpg"], "to": id}    without "to": to the first device that it finds
//!     {"op": "cancel", "id": id}

use std::io::BufRead;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use awdl::archive::Bundle;
use awdl::engine::{Engine, Options};
use awdl::link::Link;
use awdl::util::Lock;
use awdl::{Error, Result};
use serde_json::{Value, json};

fn say(v: Value) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{v}").and_then(|()| out.flush()).unwrap();
}

struct Log;

impl log::Log for Log {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, r: &log::Record) {
        eprintln!("{}: {}", r.level(), r.args());
    }
    fn flush(&self) {}
}

fn do_it(engine: &Engine, accept: &Mutex<Option<bool>>, ask: &Value) -> Result<Value> {
    let word = |key: &str| ask[key].as_str().ok_or_else(|| Error::bad(format!("no {key}")));
    Ok(match word("op")? {
        "accept" => {
            *accept.hold() = ask["accept"].as_bool();
            Value::Null
        }
        "on" => {
            engine.set_enabled(ask["on"] != false);
            Value::Null
        }
        "state" => engine.state(),
        "peers" => engine.peers().into(),
        "offers" => engine.offers().into(),
        "transfers" => engine.transfers().into(),
        "send" => {
            let paths: Vec<_> = ask["paths"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            let to = match word("to") {
                Ok(to) => to.to_owned(),
                Err(_) => anybody(engine)?,
            };
            engine.send(&to, Bundle::from_paths(&paths)?)?.into()
        }
        "cancel" => engine.cancel(word("id")?).into(),
        op => return Err(Error::bad(format!("no {op}"))),
    })
}

fn anybody(engine: &Engine) -> Result<String> {
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(id) = engine.peers().iter().find(|p| p["resolved"] == true).and_then(|p| p["id"].as_str()) {
            return Ok(id.into());
        }
        if Instant::now() > end {
            return Err(Error::bad("nobody is nearby"));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn main() -> Result<()> {
    let _ = log::set_logger(&Log);
    log::set_max_level(log::LevelFilter::Info);
    let how: Value = serde_json::from_str(&std::env::args().nth(1).unwrap_or_default()).expect("what device, as JSON");
    let word = |key: &str, other: &str| how[key].as_str().unwrap_or(other).to_owned();
    let dir = PathBuf::from(word("dir", "."));
    let accept = Arc::new(Mutex::new(Some(true)));
    let this: Arc<OnceLock<Weak<Engine>>> = Arc::default();
    let tell = {
        let (accept, this) = (accept.clone(), this.clone());
        move |what: &'static str, args: Vec<Value>| {
            let offer = args.first().and_then(|o| o["id"].as_str()).map(str::to_owned);
            say(json!({"event": [what, args]}));
            let (true, Some(offer), Some(yes)) = (what == "OfferAdded", offer, *accept.hold()) else { return };
            let this = this.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100)); // as if somebody had read it
                if let Some(engine) = this.get().and_then(Weak::upgrade) {
                    engine.answer(&offer, yes, false);
                }
            });
        }
    };
    let options = Options {
        name: word("name", "Test iPhone"), model: word("model", "iPhone"), port: 8770, quic: true, quic_port: 0,
        quiet_start: Duration::ZERO, bluetooth: None, neighbors: false, staging: dir.join("in"),
        certificate: Some(dir.join("tls")), known: Some(dir.join("known.json")), deliver: None, room: None,
        times: Default::default(),
    };
    let engine = Engine::new(Link::new(&word("interface", "awdl0")), options, Box::new(tell))?;
    let _ = this.set(Arc::downgrade(&engine));
    engine.set_receive_mode("everyone", 0)?;
    engine.browse(true);
    engine.set_enabled(true);
    for line in std::io::stdin().lock().lines() {
        let answer = line.map_err(Error::from).and_then(|line| {
            let ask = serde_json::from_str(&line).map_err(|e| Error::bad(e.to_string()))?;
            do_it(&engine, &accept, &ask)
        });
        say(answer.map_or_else(|e| json!({"error": e.to_string()}), |ok| json!({"ok": ok})));
    }
    engine.shutdown();
    Ok(())
}
