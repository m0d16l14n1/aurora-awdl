// SPDX-License-Identifier: GPL-2.0-only
//! The core at work: one thread that owns App, and the threads that talk to the outside for it.

use crate::app::{App, Effect, Msg, Role};
use serde_json::Value;
#[cfg(not(target_os = "linux"))]
use serde_json::json;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// The AWDL service, wherever it is. Nothing here waits: answers come as Msg::Reply.
pub trait Service {
    fn call(&self, tag: u64, method: &'static str, args: &Value);
    fn send_files(&self, tag: u64, peer: &str, paths: Vec<PathBuf>);
}

/// Where everything from outside goes: into the core's one queue
#[derive(Clone)]
pub struct To {
    tx: Sender<Option<Msg>>,
    over: Arc<(Mutex<bool>, Condvar)>,
}

impl To {
    pub fn new() -> (To, Receiver<Option<Msg>>) {
        let (tx, rx) = channel();
        (To { tx, over: Arc::default() }, rx)
    }

    /// False once the core is gone: the caller may end too
    pub fn send(&self, msg: Msg) -> bool {
        self.tx.send(Some(msg)).is_ok()
    }

    /// True if the core ended during this time
    pub fn wait(&self, time: Duration) -> bool {
        let over = self.over.0.lock().unwrap();
        *self.over.1.wait_timeout_while(over, time, |over| !*over).unwrap().0
    }

    fn end(&self) {
        *self.over.0.lock().unwrap() = true;
        self.over.1.notify_all();
        let _ = self.tx.send(None);
    }
}

pub fn thread(name: &str, work: impl FnOnce() + Send + 'static) {
    let started = std::thread::Builder::new().name(name.into()).spawn(work);
    if let Err(e) = started {
        eprintln!("aurora-awdl: no thread for {name}: {e}");
    }
}

/// Takes the events for the interface, as JSON, on the core's thread
pub type Sink = Box<dyn Fn(&str) + Send>;

pub struct Core {
    to: To,
    work: Option<std::thread::JoinHandle<()>>,
}

impl Core {
    /// Options: role "app" or "widget"; backend "auto", "demo", "session" (bus) or a pipe's path;
    /// helper: a command line, or nothing; tray, clock12, portal: true or false; scene: for the demo
    pub fn start(options: Value, sink: Sink) -> Core {
        let (to, rx) = To::new();
        let mine = to.clone();
        let work = std::thread::Builder::new().name("awdl-core".into()).spawn(move || work(options, mine, rx, sink)).ok();
        Core { to, work }
    }

    pub fn call(&self, name: &str, args: Value) {
        self.to.send(Msg::Ui { name: name.into(), args });
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        self.to.end();
        if let Some(work) = self.work.take() {
            let _ = work.join();
        }
    }
}

/// Without a role it is for a command, which the user waits for
pub(crate) fn service(kind: &str, options: &Value, to: &To) -> Box<dyn Service> {
    match kind {
        "demo" => Box::new(crate::demo::Demo::start(options["scene"].as_str().unwrap_or(""), to.clone())),
        #[cfg(target_os = "linux")]
        "" | "auto" => Box::new(crate::bus::Bus::start(false, options["role"].is_null(), to.clone())),
        #[cfg(target_os = "linux")]
        "session" => Box::new(crate::bus::Bus::start(true, options["role"].is_null(), to.clone())),
        #[cfg(not(target_os = "linux"))]
        "" | "auto" => Box::new(crate::pipe::Pipe::start(crate::pipe::NAME, to.clone())),
        path => Box::new(crate::pipe::Pipe::start(path, to.clone())),
    }
}

fn work(options: Value, to: To, rx: Receiver<Option<Msg>>, sink: Sink) {
    let role = if options["role"] == "widget" { Role::Widget } else { Role::App };
    let begin = Instant::now();
    let now = || begin.elapsed().as_secs_f64();
    let mut app = App::new(role, &options);
    let service = service(options["backend"].as_str().unwrap_or(""), &options, &to);
    let helper = options["helper_command"].as_array().filter(|_| role == Role::App)
        .and_then(|c| crate::helper::Helper::start(c, to.clone()));
    #[cfg(target_os = "linux")]
    let desk = (role == Role::App && options["desk"] != false)
        .then(|| crate::desk::Desk::start(options["tray"].as_bool().unwrap_or(false), to.clone()));

    #[cfg(target_os = "linux")]
    let portal = (options["portal"] == true).then(crate::portal::Portal::default);

    let mut next = Some(Msg::Tick);
    loop {
        let msg = match next.take() {
            Some(m) => m,
            None => match app.wake_at() {
                Some(at) => match rx.recv_timeout(Duration::from_secs_f64((at - now()).max(0.0) + 0.001)) {
                    Ok(Some(m)) => m,
                    Err(RecvTimeoutError::Timeout) => Msg::Tick,
                    _ => return,
                },
                None => match rx.recv() {
                    Ok(Some(m)) => m,
                    _ => return,
                },
            },
        };
        for effect in app.handle(now(), msg) {
            match effect {
                Effect::Emit(v) => sink(&v.to_string()),
                Effect::Call { tag, method, args } => service.call(tag, method, &args),
                Effect::SendFiles { tag, peer, paths } => service.send_files(tag, &peer, paths),
                Effect::RemoveDir(dir) => remove(&dir),
                #[cfg(target_os = "linux")]
                Effect::Choose { number, folder, title, accept } if portal.is_some() => {
                    let ask = crate::portal::Ask { number, folder, title: title.into(), accept: accept.into() };
                    portal.as_ref().unwrap().choose(ask, to.clone());
                }
                // The interface has Windows' dialog
                Effect::Choose { number, .. } => {
                    to.send(Msg::Chosen { number, files: None });
                }
                Effect::Reveal { path, token } => thread("awdl-reveal", move || reveal(&path, &token)),
                Effect::Helper(what) => {
                    if let Some(h) = &helper {
                        h.say(&what);
                    }
                }
                #[cfg(target_os = "linux")]
                e => {
                    if let Some(d) = &desk {
                        d.show(e);
                    }
                }
                // Without a desktop bus the interface shows them itself
                #[cfg(not(target_os = "linux"))]
                Effect::Notify { key, title, body, actions, urgent } => sink(
                    &json!({"t": "notify", "key": key, "title": title, "body": body, "urgent": urgent,
                            "actions": actions.iter().map(|(a, l)| json!({"action": a, "label": l})).collect::<Vec<_>>()}).to_string(),
                ),
                #[cfg(not(target_os = "linux"))]
                Effect::Unnotify(key) => sink(&json!({"t": "unnotify", "key": key}).to_string()),
                #[cfg(not(target_os = "linux"))]
                Effect::Tray(v) => sink(&json!({"t": "part", "name": "tray", "v": v}).to_string()),
            }
        }
    }
}

/// Only what the interface made itself for a picture from the clipboard
fn remove(dir: &std::path::Path) {
    if dir.starts_with(std::env::temp_dir()) && dir.file_name().is_some_and(|n| n.to_string_lossy().starts_with("aurora-awdl-")) {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// The file manager, with the file selected if it can do that, else just the folder
#[cfg(target_os = "linux")]
fn reveal(path: &std::path::Path, token: &str) {
    let shown = zbus::block_on(async {
        let conn = zbus::Connection::session().await?;
        let name = "org.freedesktop.FileManager1";
        conn.call_method(Some(name), "/org/freedesktop/FileManager1", Some(name), "ShowItems",
                         &(vec![crate::paths::to_url(path)], token)).await
    });
    if let (Err(_), Some(dir)) = (shown, path.parent()) {
        let _ = std::process::Command::new("xdg-open").arg(dir).status();
    }
}

#[cfg(windows)]
fn reveal(path: &std::path::Path, _token: &str) {
    use std::os::windows::process::CommandExt;
    // Explorer reads its command line in its own way: the quotes belong around the path alone
    let _ = std::process::Command::new("explorer.exe").raw_arg(format!("/select,\"{}\"", path.display())).status();
}
