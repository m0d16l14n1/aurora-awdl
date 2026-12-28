// SPDX-License-Identifier: GPL-2.0-only
//! For the tests: a receiver or a sender by itself, on any address. The first argument says which, the second
//! is JSON; what happens comes out as one line of JSON each, and words on standard input steer it.
//!
//!     share serve '{"dir": "/tmp/in", "answer": "yes"}'
//!     share send '{"port": 8770, "paths": ["a.jpg"]}'
//!
//! With "h3": true it goes over HTTP/3.

use std::io::BufRead;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use awdl::archive::Bundle;
use awdl::cert::Cert;
use awdl::http::{Client, Host, Https, Link, Offer, Sender, Server};
use awdl::quic::{self, H3};
use awdl::sock::Stop;
use awdl::upload::{Cancel, Receiver, Started, UploadGrants};
use awdl::util::{Lock, hex};
use awdl::{Error, Result};
use serde_json::{Value, json};

fn say(v: Value) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{v}").and_then(|()| out.flush()).unwrap();
}

struct Demo {
    dir: PathBuf,
    names: (String, String),
    grants: UploadGrants,
    answer: Mutex<String>,
    cancel: Mutex<Option<Cancel>>,
}

impl Receiver for Demo {
    fn dir(&self) -> PathBuf {
        self.dir.clone()
    }

    fn grants(&self) -> &UploadGrants {
        &self.grants
    }

    fn started(&self, s: Started) {
        *self.cancel.hold() = Some(s.cancel.clone());
        say(json!({"started": s.total}));
    }

    fn received(&self, _: &str, files: &[PathBuf], _: &str) -> bool {
        let dir = self.dir.canonicalize().unwrap();
        say(json!({"files": files.iter().map(|f| f.strip_prefix(&dir).unwrap()).collect::<Vec<_>>()}));
        true
    }

    fn ended(&self, _: &str, _: &str, ok: bool, error: &str) {
        *self.cancel.hold() = None;
        say(json!({"ended": ok, "error": error}));
    }
}

impl Host for Demo {
    fn names(&self) -> (String, String) {
        self.names.clone()
    }

    fn ask(&self, o: &mut Offer, gone: &mut dyn FnMut() -> bool) -> bool {
        say(json!({"ask": [o.sender, o.model, o.sender_id, o.transfer_id, o.files, o.items, hex(&o.icon), o.total]}));
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            match self.answer.hold().as_str() {
                "yes" => return true,
                "no" => return false,
                _ => {}
            }
            if gone() {
                say(json!({"gone": true}));
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }
}

fn serve(v: &Value) -> Result<()> {
    let s = |key: &str, other: &str| v[key].as_str().unwrap_or(other).to_string();
    let host = Arc::new(Demo {
        dir: s("dir", ".").into(), names: (s("name", "Air"), s("model", "Mac")), grants: UploadGrants::new(Duration::from_secs(v["unused"].as_u64().unwrap_or(30))),
        answer: Mutex::new(s("answer", "yes")), cancel: Mutex::default(),
    });
    let addr = SocketAddrV6::new(s("address", "::1").parse().unwrap(), v["port"].as_u64().unwrap_or(0) as u16, 0,
                                 v["scope"].as_u64().unwrap_or(0) as u32);
    let cert = Cert::make("test")?;
    let (port, mut stop): (u16, Box<dyn FnMut()>) = if v["h3"] == true {
        let mut server = quic::Server::start(addr, &cert, host.clone())?;
        (server.port(), Box::new(move || server.stop()))
    } else {
        let mut server = Server::start(addr, &cert, host.clone())?;
        (server.port(), Box::new(move || server.stop()))
    };
    say(json!({"port": port}));
    for line in std::io::stdin().lock().lines() {
        match line?.as_str() {
            "cancel" => {
                let cancel = host.cancel.hold().clone();
                cancel.inspect(|c| c());
            }
            "forget" => {
                host.grants.clear();
                say(json!({"forgot": true}));
            }
            "stop" => {
                let began = Instant::now();
                stop();
                say(json!({"stopped": began.elapsed().as_secs_f64()}));
            }
            word => *host.answer.hold() = word.into(),
        }
    }
    Ok(())
}

fn send(v: &Value) -> Result<()> {
    let address: Ipv6Addr = v["address"].as_str().unwrap_or("::1").parse().unwrap();
    let to = SocketAddrV6::new(address, v["port"].as_u64().unwrap() as u16, 0, v["scope"].as_u64().unwrap_or(0) as u32);
    let timeout = Duration::from_secs_f64(v["timeout"].as_f64().unwrap_or(10.0));
    if v["h3"] == true {
        let link = H3::new(to, timeout);
        send_over(link.stop(), link, v)
    } else {
        let link = Https::new(to, timeout);
        send_over(link.stop(), link, v)
    }
}

fn send_over(stop: Arc<Stop>, link: impl Link, v: &Value) -> Result<()> {
    std::thread::spawn(move || {
        if std::io::stdin().lock().lines().next().is_some() {
            stop.now();
        }
    });
    let s = |key: &str, other: &str| v[key].as_str().unwrap_or(other).to_string();
    let mut client = Client { link, sender: Sender { name: s("name", "Phone"), model: s("model", "iPhone"), id: s("id", "0123456789ab") } };
    let paths: Vec<PathBuf> = v["paths"].as_array().unwrap().iter().map(|p| p.as_str().unwrap().into()).collect();
    let mut last = (0, 0);
    let files = Bundle::from_paths(&paths);
    let result = files.and_then(|files| client.send_files(&files, &mut |info| say(json!({"asking": info.to_json()})), &mut |done, total| last = (done, total)));
    say(match result {
        Ok(_) => json!({"ok": last}),
        Err(e) => json!({"failed": e.to_string(), "kind": match &e {
            Error::Bad(_) => "bad".into(),
            Error::Cancelled => "cancelled".into(),
            Error::Declined => "declined".into(),
            Error::Io(e) => format!("{:?}", e.kind()),
        }}),
    });
    Ok(())
}

fn main() {
    awdl::serve::give_memory_back();
    let args: Vec<String> = std::env::args().collect();
    let v: Value = serde_json::from_str(&args[2]).expect("the second argument is JSON");
    let run = if args[1] == "serve" { serve } else { send };
    if let Err(e) = run(&v) {
        say(json!({"error": e.to_string()}));
        std::process::exit(1);
    }
}
