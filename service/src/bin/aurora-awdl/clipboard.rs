// SPDX-License-Identifier: GPL-2.0-only
//! The shared clipboard without the window, and the part of the desktop program that is not its interface.

use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::thread;
use std::time::Duration;

use awdl::clip::hub::Places;
use awdl::clip::pair::Devices;
use awdl::clip::screen::LockWatch;
use awdl::clip::{Board, Content, Hub, Selection, Share, Told, apple};
use awdl::session::Session;
use awdl::util::TempDir;
use awdl::{Error, Result};

use super::Signals;
use super::media::{Done, Typed, ask};
use crate::share::say;

pub const HELP: &str = "\
aurora-awdl clipboard: copy on one device, paste on the other

  aurora-awdl clipboard run            Share the clipboard until Ctrl-C. The AWDL window does the same
  aurora-awdl clipboard status         What is set up
  aurora-awdl clipboard pair           Pair a Mac that has the helper, to share both ways
  aurora-awdl clipboard unpair DEVICE  Remove a paired device: its name, or what `status` shows after it
  aurora-awdl clipboard import FOLDER  Paste here what was copied on your Apple devices: the folder has the
                                       identity files from your Mac
  aurora-awdl clipboard forget         Remove these files
  aurora-awdl clipboard allow ID       This Apple device is yours although it cannot prove that. `run` tells its ID
";

/// How long a Mac may take to pair, as in the window
const PAIR_TIME: Duration = Duration::from_secs(600);
/// For what is being done at the end. The desktop program waits a little longer.
const STOP_TIME: Duration = Duration::from_secs(3);
/// How soon a signal is seen while something else is waited for
const TURN: Duration = Duration::from_millis(100);
const RESTART: &str = "Restart the AWDL app if it is running.";

pub fn clipboard(typed: &Typed) -> Done {
    let places = Places::usual();
    Ok(match &*typed.words[1] {
        "run" => {
            typed.only([], &[])?;
            run(places, typed.interface())
        }
        "status" => {
            typed.only([], &[])?;
            say(status(&places));
            Ok(0)
        }
        "pair" => {
            typed.only([], &[])?;
            pair(&places.paired(), &Signals::hold(&[libc::SIGINT, libc::SIGTERM]))
        }
        "unpair" => {
            let [device] = typed.only(["the device"], &[])?;
            unpair(&Devices::new(&places.devices()), device)
        }
        "import" => {
            let [folder] = typed.only(["the folder"], &[])?;
            apple::import(Path::new(folder), &places.apple()).map(|what| {
                say(format!("Imported: {what} from your devices can be pasted here. {RESTART}"));
                0
            })
        }
        "forget" => {
            typed.only([], &[])?;
            apple::forget(&places.apple());
            say(format!("Removed. {RESTART}"));
            Ok(0)
        }
        "allow" => {
            let [id] = typed.only(["the ID"], &[])?;
            if apple::is_set_up(&places.apple()) {
                apple::allow(&places.apple(), id, "").map(|()| {
                    say("From now on what is copied on that device can be pasted here.");
                    0
                })
            } else {
                Err(Error::bad("no Apple device is set up here: `aurora-awdl clipboard import` comes first"))
            }
        }
        other => return Err(Error::bad(format!("clipboard has no command {other}"))),
    })
}

fn status(places: &Places) -> String {
    let mut out = format!("Shared clipboard: {}\nApple account: {}", if places.is_on() { "on" } else { "off" }, apple::describe(&places.apple()));
    for device in Devices::new(&places.devices()).all() {
        out += &format!("\nPaired: {} ({})", device.name, short(&device.id));
    }
    out
}

fn short(id: &str) -> &str {
    id.get(..16).unwrap_or(id)
}

fn unpair(devices: &Devices, which: &str) -> Result<u8> {
    let found: Vec<_> = devices.all().into_iter().filter(|d| [d.name.as_str(), short(&d.id), &d.id].contains(&which)).collect();
    if found.is_empty() {
        return Err(Error::bad(format!("no paired device is called {which}. `aurora-awdl clipboard status` lists them")));
    }
    for device in found {
        devices.remove(&device.id)?;
        say(format!("Removed {}", device.name));
    }
    Ok(0)
}

// ---------------------------------------------------------------------------------------------- without a window

/// Says it in the log. What was copied does not belong there, nor do the names of files.
struct Log(Sender<()>);

impl Told for Log {
    fn copied(&self, who: &str, _what: &str) {
        log::info!("Copied on {}", if who.is_empty() { "a device" } else { who });
    }

    fn notice(&self, text: &str) {
        log::warn!("{text}");
    }

    fn state(&self) {
        let _ = self.0.send(());
    }

    fn allow(&self, id: &str, name: &str) {
        log::warn!("“{name}” says that it is one of your devices, and cannot prove it. If it is: aurora-awdl clipboard allow {id}");
    }
}

fn run(places: Places, awdl: &str) -> Result<u8> {
    let end = Signals::hold(&[libc::SIGINT, libc::SIGTERM]);
    let (changed, changes) = channel();
    let hub = Hub::new(places, awdl, Arc::new(Log(changed)));
    hub.start()?;
    let paused = hub.clone();
    let _watch = LockWatch::start(move |locked| paused.pause(locked)).inspect_err(|e| log::info!("Whether the screen is locked is not known: {e}"));
    let mut last = String::new();
    while !end.wait_for(TURN) {
        if changes.try_iter().count() > 0 {
            let line = hub.status().line;
            if line != last {
                log::info!("{line}");
                last = line;
            }
        }
    }
    hub.stop(STOP_TIME);
    Ok(0)
}

// ----------------------------------------------------------------------------------------------------- pairing

/// Pairing needs no desktop: it also works over SSH
struct NoDesk;

impl Board for NoDesk {
    fn selection(&self) -> Selection {
        Selection::default()
    }

    fn read(&self, _: &Selection, _: &str, _: usize, _: Duration) -> Option<Vec<u8>> {
        None
    }

    fn offer(&self, _: Content) -> Result<String> {
        Err(Error::bad("there is no clipboard here"))
    }
}

enum News {
    Asked(String, String),
    /// The name of the paired device, or why there is none
    Over(Result<String, String>),
}

struct Asking(Sender<News>);

impl Told for Asking {
    fn pair(&self, name: &str, digits: &str) {
        let _ = self.0.send(News::Asked(name.into(), digits.into()));
    }

    fn pair_end(&self, name: Option<&str>, why: &str) {
        let _ = self.0.send(News::Over(name.map(String::from).ok_or_else(|| why.into())));
    }
}

fn pair(folder: &Path, end: &Signals) -> Result<u8> {
    let (send, news) = channel();
    let dir = TempDir::make()?;
    let share = Share::new(folder, Arc::new(NoDesk), Arc::default(), &dir.path().join("pasted"), Arc::new(Asking(send)));
    share.start();
    share.open_pairing(PAIR_TIME)?;
    say("Waiting for the Mac. Run there: python3 ~/.local/share/aurora-clip/mac/aurora-clip.py pair\n\
         (or, to install the helper, the command in the README)");
    loop {
        match news.recv_timeout(TURN) {
            Ok(News::Asked(name, digits)) => {
                let (first, last) = digits.split_at_checked(3).unwrap_or((&digits, ""));
                let Some(answer) = ask(&format!("Does “{name}” show {first} {last}? [y/N] "), false, end) else { return Ok(130) };
                share.answer(["y", "yes"].contains(&answer.trim().to_lowercase().as_str()));
            }
            Ok(News::Over(Ok(name))) => {
                say(format!("Paired with {name}. {RESTART}"));
                return Ok(0);
            }
            Ok(News::Over(Err(why))) => return Err(Error::bad(why)),
            Err(RecvTimeoutError::Timeout) if end.wait_for(Duration::ZERO) => return Ok(130),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Err(Error::bad("pairing ended")),
        }
    }
}

// ---------------------------------------------------------------------------------------- for the desktop program

/// `aurora-awdl session`: lines of JSON on both ends, see docs/ui.md. It ends with its input.
pub fn session(typed: &Typed) -> Done {
    if typed.words.len() > 1 || typed.options.iter().any(|(name, _)| !["--interface", "--verbose"].contains(name)) {
        return Err(Error::bad("session is for the AWDL app and takes nothing"));
    }
    Ok(talk(typed.interface()))
}

fn talk(awdl: &str) -> Result<u8> {
    let end = Signals::hold(&[libc::SIGINT, libc::SIGTERM]);
    // Only messages go there, whatever a library has to say
    let out = io::stdout().as_fd().try_clone_to_owned()?;
    // SAFETY: both are open
    if unsafe { libc::dup2(2, 1) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let session = Arc::new(Session::start(std::fs::File::from(out), awdl)?);
    let reader = session.clone();
    thread::Builder::new().name("session-input".into()).spawn(move || {
        reader.feed(io::stdin().lock());
        // SAFETY: this program is there, and waits for it
        unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
    })?;
    end.wait();
    session.stop(STOP_TIME);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn typed(line: &str) -> Typed {
        Typed::read(&line.split_whitespace().map(OsString::from).collect::<Vec<_>>()).unwrap()
    }

    /// Only what ends before it touches anything of the user
    #[test]
    fn command_lines() {
        for line in ["clipboard fly", "clipboard run now", "clipboard status --port 1", "clipboard pair x", "clipboard unpair", "clipboard import",
                     "clipboard import a b", "clipboard forget all", "clipboard allow"] {
            assert!(clipboard(&typed(line)).is_err(), "{line}");
        }
        for line in ["session x", "session --port 1"] {
            assert!(session(&typed(line)).is_err(), "{line}");
        }
    }

    #[test]
    fn what_is_set_up() {
        let dir = TempDir::make().unwrap();
        let at = |name| dir.path().join(name);
        let places = Places { config: at("config"), cache: at("cache"), runtime: at("run") };
        assert_eq!(status(&places), "Shared clipboard: on\nApple account: not set up");
        std::fs::create_dir_all(places.paired()).unwrap();
        let (one, two) = ("a1".repeat(32), "b2".repeat(32));
        let list = format!(r#"[{{"id": "{one}", "name": "Mac", "kind": "mac", "cert": "x"}}, {{"id": "{two}", "name": "Mini", "kind": "mac", "cert": "x"}}]"#);
        std::fs::write(places.devices(), list).unwrap();
        std::fs::write(at("config").join("settings.json"), r#"{"on": false}"#).unwrap();
        let known = Devices::new(&places.devices());
        assert_eq!(status(&places), "Shared clipboard: off\nApple account: not set up\nPaired: Mac (a1a1a1a1a1a1a1a1)\nPaired: Mini (b2b2b2b2b2b2b2b2)");
        assert!(unpair(&known, "nobody").is_err());
        assert_eq!(unpair(&known, "Mac").unwrap(), 0);
        assert_eq!(unpair(&known, short(&two)).unwrap(), 0);
        assert!(known.is_empty());
    }
}
