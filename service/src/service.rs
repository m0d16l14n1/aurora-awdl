// SPDX-License-Identifier: GPL-2.0-only
//! The service around the engine: what is kept over a restart, whose Downloads files go to, and the calls of
//! docs/ipc.md, whichever way they come: over D-Bus (bus.rs) or through a pipe (pipe.rs).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use crate::archive::Bundle;
use crate::engine::{Engine, Options, Tell};
use crate::link::Link;
use crate::user::User;
use crate::util::{Lock, token_hex};
use crate::{Error, Result};

/// Looking for devices goes on for so long after the last one who wanted to: the panel looks through one short
/// process after another, and starting over each time would mean new Bluetooth adverts every second.
const LINGER: Duration = Duration::from_secs(4);

pub struct Service {
    pub engine: Arc<Engine>,
    dir: PathBuf,
    kept: Arc<Mutex<Kept>>,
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
    pub fn new(link: Link, mut options: Options, dir: &Path, tell: Tell) -> Result<Service> {
        fs::create_dir_all(dir)?;
        let incoming = dir.join("incoming");
        fs::create_dir_all(&incoming)?;
        // Whoever gets files goes through here to his box, and sees no other
        #[cfg(unix)]
        fs::set_permissions(&incoming, std::os::unix::fs::PermissionsExt::from_mode(0o711))?;
        let _ = fs::remove_dir_all(dir.join("outgoing")); // of a version that made copies

        let kept: Arc<Mutex<Kept>> = Arc::default();
        let (whose, staging) = (kept.clone(), incoming.clone());
        options.deliver = Some(Arc::new(move |transfer, files| {
            let Some(owner) = whose.hold().owner.clone() else { return Ok(files.to_vec()) }; // nobody at a desktop: they stay
            owner.take(&boxed(&staging, transfer, files)?)
        }));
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
        Ok(Service { engine, dir: dir.into(), kept, pokes: Mutex::new(Some(pokes)) })
    }

    /// Bring back what was set before. Not before others can reach us: until then we may be one too many.
    pub fn begin(&self) {
        let saved: Value = fs::read(self.state_file()).ok().and_then(|data| serde_json::from_slice(&data).ok()).unwrap_or_default();
        let owner = {
            let mut kept = self.kept.hold();
            kept.name = saved["name"].as_str().and_then(|name| self.engine.set_name(name).ok());
            kept.owner = User::from_json(&saved["owner"]);
            kept.owner.clone()
        };
        if let Some(mode) = saved["receive_mode"].as_str().filter(|m| *m != "off")
            && let Err(e) = self.engine.set_receive_mode(mode, 0)
        {
            log::warn!("{}: {e}", self.state_file().display());
        }
        if saved["enabled"] == true {
            self.engine.set_enabled(true);
        }
        for left in owner.is_some().then(|| boxes(&self.dir.join("incoming"))).into_iter().flatten() {
            let mut files: Vec<String> = fs::read_dir(&left).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into()).collect();
            files.sort();
            let Some(owner) = owner.clone().filter(|_| !files.is_empty()) else {
                let _ = fs::remove_dir(&left);
                continue;
            };
            log::info!("Received before we were stopped, saved now: {}", left.display());
            self.engine.recover(files, move || owner.take(&left));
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

    fn own(&self, who: Option<&User>) {
        self.kept.hold().owner = who.cloned();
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
