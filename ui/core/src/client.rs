// SPDX-License-Identifier: GPL-2.0-only
//! The service for a program that does one thing after the other, and waits for each: the command line.
//!
//! Nothing is asked again and again: the service says what changes, and that is kept here.

use crate::app::Msg;
use crate::run::{Service, To, service};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// A service that hangs is as good as none. The time somebody needs to type a password does not count.
const ANSWERS_WITHIN: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq)]
pub enum Stop {
    /// It cannot be done, and this is why
    Problem(String),
    /// The service is there, but not for this session
    NotAllowed(String),
    /// Ctrl-C
    Interrupted,
}

pub type Result<T> = std::result::Result<T, Stop>;

pub struct Client {
    to: To,
    rx: Receiver<Option<Msg>>,
    service: Box<dyn Service>,
    tag: u64,
    reply: Option<std::result::Result<Value, String>>,
    line: Option<String>,
    connected: bool,
    /// It answers, but a password may have to be typed before it says more
    asking: bool,
    /// Why the service is not there, or no longer. One that comes back knows nothing of what we began.
    gone: Option<Stop>,
    pub state: Value,
    pub peers: Vec<Value>,
    transfers: HashMap<String, Value>,
}

/// To tell the client something from another thread
#[derive(Clone)]
pub struct Teller(To);

impl Teller {
    pub fn interrupt(&self) {
        self.0.send(Msg::Ui { name: "interrupt".into(), args: Value::Null });
    }
}

fn list(v: &mut Value) -> Vec<Value> {
    if let Value::Array(list) = v.take() { list } else { vec![] }
}

impl Client {
    /// `backend` as for the core: "" is the usual one. `ready` gets a way to interrupt the client, also
    /// while this still waits.
    pub fn connect(backend: &str, ready: impl FnOnce(Teller)) -> Result<Client> {
        let (to, rx) = To::new();
        ready(Teller(to.clone()));
        Client::new(service(backend, &Value::Null, &to), to, rx).connected(ANSWERS_WITHIN)
    }

    fn new(service: Box<dyn Service>, to: To, rx: Receiver<Option<Msg>>) -> Client {
        Client {
            service, to, rx, tag: 0, reply: None, line: None, connected: false, asking: false, gone: None,
            state: Value::Null, peers: vec![], transfers: HashMap::new(),
        }
    }

    fn connected(mut self, within: Duration) -> Result<Client> {
        let end = Instant::now() + within;
        while !self.connected {
            if !self.wait((!self.asking).then_some(end))? {
                return Err(Stop::Problem("The AWDL service does not answer".into()));
            }
            self.there()?;
        }
        Ok(self)
    }

    /// Still the one we began with?
    pub fn there(&self) -> Result<()> {
        self.gone.clone().map_or(Ok(()), Err)
    }

    /// Until something has happened. False if nothing did by `until`.
    pub fn wait(&mut self, until: Option<Instant>) -> Result<bool> {
        let msg = match until {
            Some(until) => match self.rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Err(RecvTimeoutError::Timeout) => return Ok(false),
                msg => msg.ok().flatten(),
            },
            None => self.rx.recv().ok().flatten(),
        };
        match msg {
            Some(Msg::Up(mut all)) if !self.connected => {
                self.connected = true;
                self.state = all["state"].take();
                self.peers = list(&mut all["peers"]);
                self.transfers = list(&mut all["transfers"]).into_iter().map(|t| (id(&t), t)).collect();
            }
            Some(Msg::Asking) => self.asking = true,
            Some(Msg::Down(why)) => self.gone = Some(Stop::Problem(why)),
            Some(Msg::NotAllowed(why)) => self.gone = Some(Stop::NotAllowed(why)),
            Some(Msg::Signal { name, mut args }) if !args.is_empty() => match &*name {
                "StateChanged" => self.state = args[0].take(),
                "PeersChanged" => self.peers = list(&mut args[0]),
                "TransferChanged" => {
                    self.transfers.insert(id(&args[0]), args[0].take());
                }
                _ => {}
            },
            Some(Msg::Reply { tag, result }) if tag == self.tag => self.reply = Some(result),
            Some(Msg::Ui { name, args }) => match &*name {
                "line" => self.line = Some(args.as_str().unwrap_or_default().into()),
                _ => return Err(Stop::Interrupted),
            },
            _ => {}
        }
        Ok(true)
    }

    fn answer(&mut self) -> Result<Value> {
        loop {
            if let Some(reply) = self.reply.take() {
                return reply.map_err(Stop::Problem);
            }
            self.wait(None)?; // the service going away is an answer, too
        }
    }

    /// Takes as long as it does: somebody may have to type a password first
    pub fn call(&mut self, method: &'static str, args: Value) -> Result<Value> {
        self.tag += 1;
        self.reply = None;
        self.service.call(self.tag, method, &args);
        self.answer()
    }

    /// Hands the files over; the transfer's ID
    pub fn send_files(&mut self, peer: &str, paths: Vec<PathBuf>) -> Result<String> {
        self.tag += 1;
        self.reply = None;
        self.service.send_files(self.tag, peer, paths);
        let answer = self.answer().or_else(|stop| {
            // All of them may have been handed over already, and it would go on without us
            if stop == Stop::Interrupted {
                let end = Instant::now() + Duration::from_secs(2);
                while self.reply.is_none() && self.wait(Some(end)) == Ok(true) {}
                if let Some(Ok(id)) = self.reply.take() {
                    self.call("Cancel", json!([id]))?;
                }
            }
            Err(stop)
        })?;
        Ok(answer.as_str().unwrap_or_default().into())
    }

    pub fn transfer(&self, id: &str) -> Option<&Value> {
        self.transfers.get(id)
    }

    /// What is typed into the terminal, without the end of the line; none at its end
    pub fn read_line(&mut self) -> Result<Option<String>> {
        let to = self.to.clone();
        self.line = None;
        // Aside: this way Ctrl-C ends the wait for it
        crate::run::thread("awdl-line", move || {
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            to.send(Msg::Ui { name: "line".into(), args: line.into() });
        });
        loop {
            if let Some(line) = self.line.take() {
                return Ok((!line.is_empty()).then(|| line.trim().into()));
            }
            self.wait(None)?;
        }
    }
}

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Nobody;

    impl Service for Nobody {
        fn call(&self, _: u64, _: &'static str, _: &Value) {}
        fn send_files(&self, _: u64, _: &str, _: Vec<PathBuf>) {}
    }

    /// A service that says these, each after so many milliseconds; it has 200 for its first answer
    fn meet(says: Vec<(u64, Msg)>) -> Result<Client> {
        let (to, rx) = To::new();
        let client = Client::new(Box::new(Nobody), to.clone(), rx);
        std::thread::spawn(move || {
            for (after, msg) in says {
                std::thread::sleep(Duration::from_millis(after));
                to.send(msg);
            }
        });
        client.connected(Duration::from_millis(200))
    }

    #[test]
    fn a_password_takes_as_long_as_it_does() {
        let up = || Msg::Up(json!({"state": {"name": "Air"}, "peers": [], "transfers": []}));
        assert_eq!(meet(vec![(0, Msg::Asking), (600, up())]).ok().unwrap().state["name"], "Air");
        assert_eq!(meet(vec![(0, Msg::Asking), (600, Msg::NotAllowed("no".into()))]).err(), Some(Stop::NotAllowed("no".into())));
        assert_eq!(meet(vec![(0, Msg::Asking), (600, Msg::Down("gone".into()))]).err(), Some(Stop::Problem("gone".into())));
        let interrupt = Msg::Ui { name: "interrupt".into(), args: Value::Null };
        assert_eq!(meet(vec![(0, Msg::Asking), (600, interrupt)]).err(), Some(Stop::Interrupted));
        // One that says nothing at all is not waited for
        assert_eq!(meet(vec![(600, up())]).err(), Some(Stop::Problem("The AWDL service does not answer".into())));
    }
}
