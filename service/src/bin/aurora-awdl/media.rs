// SPDX-License-Identifier: GPL-2.0-only
//! AirPlay, a second display, and links and texts for other computers: the commands that do most of their work themselves,
//! without the service. The shared clipboard is one of them as well, see clipboard.rs.

use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::mpsc::{TryRecvError, channel};
use std::time::Duration;

use awdl::airplay::{self, Client, Receiver, Target};
use awdl::handoff;
use awdl::link::{INTERFACE, Link};
use awdl::mdns::ServiceRecord;
use awdl::plist::Plist;
use awdl::sidecar::{self, DisplayServer};
use awdl::user::{self, User};
use awdl::util::computer_name;
use awdl::{Error, Result, names};
use awdl_ui_core::client::Stop;

use crate::share::{self, say};
use super::{Signals, clipboard};

const AIRPLAY: &str = "\
aurora-awdl airplay: photos and videos on a TV, or from others

  aurora-awdl airplay discover         List the receivers nearby
  aurora-awdl airplay info ADDRESS     What a receiver says about itself
  aurora-awdl airplay send FILE        Show a photo or a video, or what is at an address (http://...)
  aurora-awdl airplay receive          Take photos and links over AWDL, until Ctrl-C (needs root)

  -t, --timeout SECONDS  How long to look for receivers (5)
      --awdl-only        Only those on AWDL, not the ones on your network
      --target NAME      send: the receiver, a part of its name or its address. Without, the first one found
      --wait SECONDS     send: how long to stay for a video. Without, until it was played
  -d, --dir FOLDER       receive: where the photos go (AirPlay in your Downloads)
      --name NAME        receive: what others see (the name of this computer)
  -p, --port PORT        receive: 7000
      --hci NUMBER       receive: the Bluetooth adapter (0)
      --no-ble           receive: do not tell devices nearby over Bluetooth
";

const DISPLAY: &str = "\
aurora-awdl display: an iPad, or anything with a browser, as a second display

  aurora-awdl display serve            Show a second monitor to the device that opens the link, until Ctrl-C
  aurora-awdl display discover         List your devices and other displays on AWDL

      --view-only        serve: the other device only looks, and moves nothing here
      --source SOURCE    serve: portal: a second monitor from the desktop. pipewire: the stream --pipewire-node.
                         x11: the screen itself. test: a test picture. Without, the first of them that works
      --pipewire-node ID serve: which stream
      --width PIXELS     serve: the size of the picture, unless the desktop decides (1600)
      --height PIXELS    serve: the same (1000)
      --fps NUMBER       serve: up to so many pictures in a second (30)
      --quality NUMBER   serve: of the pictures, from 20 to 95 (80)
      --name NAME        serve: what others see (the name of this computer)
  -p, --port PORT        serve: 8775, or another one if that is taken
  -t, --timeout SECONDS  discover: how long to look (5)
";

const HANDOFF: &str = "\
aurora-awdl handoff: links and texts for your other devices

  aurora-awdl handoff push-url LINK    Open a link on an iPhone, iPad, Mac or Linux computer nearby
  aurora-awdl handoff daemon           Share what you copy with another Linux computer, until Ctrl-C
  aurora-awdl handoff scan             What Apple devices nearby announce over Bluetooth (needs root)

      --to NAME          push-url: the device, its name or a part of it. Without, it asks if there are several
      --title TEXT       push-url: what the link is called there
  -t, --timeout SECONDS  push-url: how long to look for devices. scan: when to end. Without, at Ctrl-C
      --passphrase TEXT  daemon: the same on both computers. Without, it takes AURORA_AWDL_PASSPHRASE or asks
      --no-clipboard     daemon: only take what comes, send nothing
      --name NAME        daemon: what the other computer sees (the name of this computer)
  -p, --port PORT        daemon: 8776, or another one if that is taken
      --hci NUMBER       scan: the Bluetooth adapter (0)
";

/// Every option there is: long, short, and whether it takes a value
const OPTIONS: [(&str, &str, bool); 23] = [
    ("--interface", "-i", true), ("--verbose", "-v", false), ("--help", "-h", false), ("--timeout", "-t", true), ("--awdl-only", "", false),
    ("--target", "", true), ("--wait", "", true), ("--dir", "-d", true), ("--name", "", true), ("--port", "-p", true), ("--hci", "", true),
    ("--no-ble", "", false), ("--to", "--to-model", true), ("--title", "", true), ("--passphrase", "", true), ("--no-clipboard", "", false),
    ("--view-only", "", false), ("--source", "", true), ("--pipewire-node", "", true), ("--width", "", true), ("--height", "", true),
    ("--fps", "", true), ("--quality", "", true),
];

/// What somebody typed, taken apart
#[derive(Debug, Default)]
pub(super) struct Typed {
    pub(super) words: Vec<String>,
    pub(super) options: Vec<(&'static str, String)>,
}

impl Typed {
    pub(super) fn read(args: &[OsString]) -> Result<Typed> {
        let mut out = Typed::default();
        let mut args = args.iter().map(|a| a.to_str().ok_or_else(|| Error::bad(format!("{} is no text", a.display()))));
        while let Some(arg) = args.next() {
            let arg = arg?;
            let (name, given) = match arg.split_once('=') {
                Some((name, value)) if name.starts_with("--") => (name, Some(value)),
                _ => (arg, None),
            };
            if name == "--" {
                out.words.extend(args.by_ref().collect::<Result<Vec<_>>>()?.into_iter().map(String::from));
            } else if !name.starts_with('-') || name.len() == 1 {
                out.words.push(arg.into());
            } else {
                let known = OPTIONS.iter().find(|(long, short, _)| *long == name || *short == name);
                let &(long, _, valued) = known.ok_or_else(|| Error::bad(format!("There is no option {name}")))?;
                let value = match given {
                    Some(_) if !valued => return Err(Error::bad(format!("{name} takes no value"))),
                    Some(value) => value,
                    None if valued => args.next().ok_or_else(|| Error::bad(format!("{name} needs a value")))??,
                    None => "",
                };
                out.options.push((long, value.into()));
            }
        }
        Ok(out)
    }

    /// The last one counts
    fn text(&self, name: &str) -> Option<&str> {
        self.options.iter().rev().find(|(n, _)| *n == name).map(|(_, v)| v.as_str())
    }

    fn has(&self, name: &str) -> bool {
        self.text(name).is_some()
    }

    fn number<T: FromStr>(&self, name: &str, otherwise: T) -> Result<T> {
        self.text(name).map_or(Ok(otherwise), |v| v.parse().map_err(|_| Error::bad(format!("{name}: {v} is no number for it"))))
    }

    /// None also for 0, which means the same: as long as it takes
    fn time(&self, name: &str) -> Result<Option<Duration>> {
        let Some(given) = self.text(name) else { return Ok(None) };
        let time = given.parse().ok().and_then(|s| Duration::try_from_secs_f64(s).ok()).ok_or_else(|| Error::bad(format!("{name}: {given} is no time")))?;
        Ok(Some(time).filter(|t| !t.is_zero()))
    }

    pub(super) fn interface(&self) -> &str {
        self.text("--interface").unwrap_or(INTERFACE)
    }

    /// The words after the command, if they are as many as it takes, and no options but these
    pub(super) fn only<const N: usize>(&self, what: [&str; N], options: &[&str]) -> Result<[&str; N]> {
        let command = self.words[..2].join(" ");
        if let Some((name, _)) = self.options.iter().find(|(n, _)| !options.contains(n) && !["--interface", "--verbose"].contains(n)) {
            return Err(Error::bad(format!("{command} has no option {name}")));
        }
        let given: Vec<&str> = self.words[2..].iter().map(String::as_str).collect();
        if let Some(more) = given.get(N) {
            return Err(Error::bad(format!("{command}: what is {more} for?")));
        }
        given.try_into().map_err(|given: Vec<&str>| Error::bad(format!("{command}: {} is missing", what[given.len()])))
    }
}

/// How it went, with the exit code. The outer error is one in the command line.
pub(super) type Done = Result<Result<u8>>;

/// All of the command line; the first word is one of ours.
pub fn run(args: &[OsString]) -> ExitCode {
    let typed = match Typed::read(args) {
        Ok(typed) => typed,
        Err(e) => return wrong(&e),
    };
    let (help, command): (_, fn(&Typed) -> Done) = match typed.words.first().map(String::as_str) {
        Some("handoff") => (HANDOFF, handoff),
        Some("display") => (DISPLAY, display),
        Some("clipboard") => (clipboard::HELP, clipboard::clipboard),
        Some("session") => ("aurora-awdl session: what the AWDL app runs for the shared clipboard and the second display", clipboard::session),
        _ => (AIRPLAY, airplay),
    };
    if typed.has("--help") || typed.words.len() < 2 && typed.words[..] != ["session"] {
        say(help.trim_end());
        return if typed.has("--help") { ExitCode::SUCCESS } else { ExitCode::from(2) };
    }
    awdl::logger::start(typed.has("--verbose"), None);
    match command(&typed) {
        Ok(Ok(code)) => code.into(),
        Ok(Err(e)) => {
            eprintln!("aurora-awdl: {e}");
            ExitCode::FAILURE
        }
        Err(e) => wrong(&e),
    }
}

fn wrong(why: &Error) -> ExitCode {
    eprintln!("aurora-awdl: {why}. --help says what there is.");
    ExitCode::from(2)
}

// ------------------------------------------------------------------------------------------------ airplay

fn airplay(typed: &Typed) -> Done {
    let ifname = typed.interface();
    let find = || -> Result<Vec<Target>> {
        Ok(airplay::discover(ifname, typed.time("--timeout")?.unwrap_or(Duration::from_secs(5)), !typed.has("--awdl-only")))
    };
    Ok(match &*typed.words[1] {
        "discover" => {
            typed.only([], &["--timeout", "--awdl-only"])?;
            say(list(&find()?));
            Ok(0)
        }
        "info" => {
            let [address] = typed.only(["the address"], &[])?;
            let target = Target::parse(address, ifname)?;
            Client::new(&target).and_then(|mut c| c.info()).map(|info| {
                say(told(&info));
                0
            })
        }
        "send" => {
            let [media] = typed.only(["what to show"], &["--timeout", "--awdl-only", "--target", "--wait"])?;
            let (wait, found) = (typed.time("--wait")?, find()?);
            match choose(found, typed.text("--target"), ifname) {
                Some(target) => airplay::cast(&target, media, wait).map(|status| {
                    say(format!("{media} is on {} ({target}): HTTP {status}", shown(&target.name)));
                    0
                }),
                None => Err(Error::bad(match typed.text("--target") {
                    Some(name) => format!("there is no AirPlay receiver {name}"),
                    None => "no AirPlay receiver was found".into(),
                })),
            }
        }
        "receive" => {
            typed.only([], &["--dir", "--name", "--port", "--hci", "--no-ble"])?;
            let owner = User::behind_sudo();
            let folder = match typed.text("--dir") {
                Some(dir) => airplay::from_home(dir, user::home(owner.as_ref()).ok()),
                None => user::downloads_of(owner.as_ref())?.join("AirPlay"),
            };
            let name = typed.text("--name").map_or_else(computer_name, String::from);
            let adapter = typed.number("--hci", 0)?;
            let options = airplay::Options {
                ifname, name: &name, port: typed.number("--port", airplay::PORT)?, folder: &folder, owner,
                adapter: (!typed.has("--no-ble")).then_some(adapter),
            };
            let end = Signals::hold(&[libc::SIGINT, libc::SIGTERM]);
            Receiver::start(&options).map(|_receiver| {
                end.wait();
                0
            })
        }
        other => return Err(Error::bad(format!("airplay has no command {other}"))),
    })
}

// ------------------------------------------------------------------------------------------------ display

fn display(typed: &Typed) -> Done {
    Ok(match &*typed.words[1] {
        "discover" => {
            typed.only([], &["--timeout"])?;
            let time = typed.time("--timeout")?.unwrap_or(Duration::from_secs(5));
            sidecar::discover(typed.interface(), time).map(|found| {
                say(displays(&found, typed.interface()));
                0
            })
        }
        "serve" => {
            typed.only([], &["--view-only", "--source", "--pipewire-node", "--width", "--height", "--fps", "--quality", "--name", "--port"])?;
            let usual = sidecar::Options::default();
            let options = sidecar::Options {
                ifname: typed.interface().into(), name: typed.text("--name").unwrap_or_default().into(), port: typed.number("--port", usual.port)?,
                source: typed.text("--source").map_or(Ok(usual.source), str::parse)?, width: typed.number("--width", usual.width)?,
                height: typed.number("--height", usual.height)?, fps: typed.number("--fps", usual.fps)?, quality: typed.number("--quality", usual.quality)?,
                node: typed.text("--pipewire-node").map(String::from), input: !typed.has("--view-only"), ..usual
            };
            let end = Signals::hold(&[libc::SIGINT, libc::SIGTERM]);
            // The desktop asks the user first, and Ctrl-C must not wait for the answer. The question goes away with us.
            let (tell, started) = channel();
            std::thread::spawn(move || tell.send(DisplayServer::start(options)));
            let display = loop {
                match started.try_recv() {
                    Ok(display) => break display,
                    Err(TryRecvError::Empty) if end.wait_for(Duration::from_millis(50)) => return Ok(Ok(130)),
                    Err(TryRecvError::Empty) => {}
                    Err(TryRecvError::Disconnected) => break Err(Error::bad("the display did not start")),
                }
            };
            display.and_then(|display| {
                say("Open one of these on the other device. The first device that does has the display for itself:");
                display.urls().iter().for_each(|url| say(format!("  {url}")));
                while !end.wait_for(Duration::from_millis(500)) {
                    if display.over() {
                        return Err(Error::bad(if display.showed() { "the desktop ended the second display" } else { sidecar::NO_PICTURE }));
                    }
                }
                Ok(0)
            })
        }
        other => return Err(Error::bad(format!("display has no command {other}"))),
    })
}

fn displays(found: &[ServiceRecord], ifname: &str) -> String {
    if found.is_empty() {
        return "No devices of yours and no displays were found on AWDL.".into();
    }
    let lines = found.iter().enumerate().map(|(i, s)| {
        let kind = if s.service_type == awdl::dns::DISPLAY_SERVICE { "display" } else { "device" };
        let model = [s.txt.get("rpmd"), s.txt.get("model")].into_iter().flatten().map(|m| m.to_string()).find(|m| !m.is_empty());
        let address = s.ipv6.map_or("?".into(), |ip| format!("[{ip}%{ifname}]:{}", s.port));
        format!("[{}] {} ({kind}) host={} addr={address} model={}", i + 1, shown(&s.instance), shown(&s.host_name), names::shown(&model.unwrap_or_default(), "-", 63))
    });
    lines.collect::<Vec<_>>().join("\n")
}

// ------------------------------------------------------------------------------------------------ handoff

fn handoff(typed: &Typed) -> Done {
    Ok(match &*typed.words[1] {
        "push-url" => {
            let [link] = typed.only(["the link"], &["--timeout", "--to", "--title"])?;
            if !link.starts_with("http://") && !link.starts_with("https://") {
                return Err(Error::bad(format!("{link} is no link to the web (http:// or https://)")));
            }
            let (time, title, to) = (typed.time("--timeout")?, typed.text("--title").unwrap_or_default(), typed.text("--to").unwrap_or_default());
            let sent = crate::connect(&Link::new(typed.interface())).and_then(|mut c| share::send(&mut c, Vec::new(), Some(link.into()), title, to, time));
            match sent {
                Err(Stop::Interrupted) => Ok(130),
                Err(Stop::Problem(why) | Stop::NotAllowed(why)) => Err(Error::bad(why)),
                Ok(code) => Ok(code),
            }
        }
        "daemon" => {
            typed.only([], &["--port", "--name", "--passphrase", "--no-clipboard"])?;
            let port = typed.number("--port", handoff::PORT)?;
            let end = Signals::hold(&[libc::SIGINT, libc::SIGTERM]);
            let given = typed.text("--passphrase").map(String::from).or_else(|| std::env::var("AURORA_AWDL_PASSPHRASE").ok());
            let asked = given.filter(|p| !p.is_empty()).or_else(|| ask("Passphrase (the same on both computers): ", true, &end));
            let Some(passphrase) = asked else { return Ok(Ok(130)) };
            if passphrase.is_empty() {
                return Ok(Err(Error::bad("handoff daemon needs a passphrase, the same on both computers: everything you copy goes to the \
                                          computers that know it.\nSet AURORA_AWDL_PASSPHRASE, or use --passphrase.")));
            }
            let name = typed.text("--name").map_or_else(computer_name, String::from);
            let options = handoff::Options { ifname: typed.interface(), name: &name, port, passphrase: &passphrase, watch: !typed.has("--no-clipboard") };
            handoff::Service::start(&options).map(|_service| {
                end.wait();
                0
            })
        }
        "scan" => {
            typed.only([], &["--timeout", "--hci"])?;
            let (time, adapter) = (typed.time("--timeout")?, typed.number("--hci", 0)?);
            let end = Signals::hold(&[libc::SIGINT, libc::SIGTERM]);
            let heard = handoff::scan(adapter, |frame| {
                let now = awdl::util::unix_time() as i64;
                let (hour, minute) = awdl_ui_core::clock::local(now);
                say(format!("[{hour:02}:{minute:02}:{:02}] {} (0x{:02x}): {}", now % 60, frame.name(), frame.kind, handoff::describe(frame)));
            });
            heard.map(|_listener| {
                match time {
                    Some(time) => _ = end.wait_for(time),
                    None => end.wait(),
                }
                0
            })
        }
        other => return Err(Error::bad(format!("handoff has no command {other}"))),
    })
}

/// Ask the user. Something `hidden` is not seen on the screen, and only a terminal is asked for it; empty if
/// there is none. None: one of these signals came first. They are held back until here, or they would leave
/// the terminal without its echo.
pub(super) fn ask(question: &str, hidden: bool, end: &Signals) -> Option<String> {
    let mut line = String::new();
    if hidden && !std::io::stdin().is_terminal() {
        return Some(line);
    }
    eprint!("{question}");
    let _ = std::io::stderr().flush();
    // SAFETY: the struct lives here, and is used only if the first call has filled it
    let before = unsafe {
        let mut mode: libc::termios = std::mem::zeroed();
        (hidden && libc::tcgetattr(0, &mut mode) == 0).then(|| {
            let hidden = libc::termios { c_lflag: mode.c_lflag & !libc::ECHO, ..mode };
            libc::tcsetattr(0, libc::TCSAFLUSH, &hidden);
            mode
        })
    };
    // The terminal hands over whole lines
    let typed = || unsafe { libc::poll(&mut libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 }, 1, 100) } > 0; // SAFETY: one struct, as it says
    let ended = loop {
        if end.wait_for(Duration::ZERO) {
            break true;
        }
        if typed() {
            let _ = std::io::stdin().read_line(&mut line); // no text: as if nothing had been typed
            break false;
        }
    };
    if let Some(mode) = before {
        // SAFETY: as above
        unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &mode) };
    }
    if hidden || ended {
        eprintln!();
    }
    (!ended).then(|| line.trim_end_matches(['\r', '\n']).into())
}

fn shown(name: &str) -> String {
    names::shown(name, "?", 63)
}

fn list(found: &[Target]) -> String {
    if found.is_empty() {
        return "No AirPlay receivers were found.".into();
    }
    let or = |text: &str, other: &str| names::shown(text, other, 63);
    let lines = found.iter().enumerate().map(|(i, t)| {
        format!("[{}] {} ({}) addr={t} iface={} id={}", i + 1, shown(&t.name), or(t.model(), "AirPlay"), or(&t.ifname, "?"), or(t.id(), "-"))
    });
    lines.collect::<Vec<_>>().join("\n")
}

fn told(info: &Plist) -> String {
    let Plist::Dict(entries) = info else { return String::new() };
    let mut lines: Vec<String> = entries.iter().map(|(key, value)| {
        let value = value.text().map_or_else(|| value.to_json().to_string(), String::from);
        format!("{}: {}", names::shown(key, "?", 100), names::shown(&value, "", 2000))
    }).collect();
    lines.sort();
    lines.join("\n")
}

/// The one that was asked for, also if only its address is known; or the first one
fn choose(found: Vec<Target>, wanted: Option<&str>, ifname: &str) -> Option<Target> {
    let Some(wanted) = wanted else { return found.into_iter().next() };
    let typed = || Target::parse(wanted, ifname).ok().filter(|_| wanted.contains([':', '.']));
    found.into_iter().find(|t| t.answers_to(wanted)).or_else(typed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(line: &str) -> Result<Typed> {
        Typed::read(&line.split_whitespace().map(OsString::from).collect::<Vec<_>>())
    }

    #[test]
    fn command_lines() {
        let t = typed("-i test0 airplay send --target=a=b x.mp4 --wait 2.5 -v").unwrap();
        assert_eq!((t.interface(), t.text("--target"), t.has("--verbose"), t.has("--timeout")), ("test0", Some("a=b"), true, false));
        assert_eq!(t.time("--wait").unwrap(), Some(Duration::from_millis(2500)));
        assert_eq!(t.only(["it"], &["--target", "--wait"]).unwrap(), ["x.mp4"]);
        assert!(t.only(["it"], &["--target"]).unwrap_err().to_string().contains("airplay send has no option --wait"));
        assert!(t.only([], &["--target", "--wait"]).unwrap_err().to_string().contains("what is x.mp4 for?"));
        assert!(t.only(["it", "the other"], &["--target", "--wait"]).unwrap_err().to_string().contains("the other is missing"));
        assert_eq!(typed("airplay send -- -t").unwrap().words, ["airplay", "send", "-t"]);
        assert_eq!(typed("airplay send x --wait 0").unwrap().time("--wait").unwrap(), None);
        for line in ["airplay --fast", "airplay --no-ble=1", "airplay --port"] {
            assert!(typed(line).is_err(), "{line}");
        }
        for line in ["airplay fly", "airplay info", "airplay info x::y", "airplay discover -t soon", "airplay receive -p 70000", "airplay discover x"] {
            assert!(airplay(&typed(line).unwrap()).is_err(), "{line}");
        }
        for line in ["display", "display fly", "display serve x", "display serve --source tv", "display serve --width wide", "display serve --port 70000",
                     "display discover --fps 3"] {
            assert!(typed(line).is_ok_and(|t| t.words.len() < 2 || display(&t).is_err()), "{line}");
        }
        assert_eq!(typed("handoff push-url x --to-model iPhone").unwrap().text("--to"), Some("iPhone"));
        for line in ["handoff fly", "handoff push-url", "handoff push-url file:///etc/passwd", "handoff push-url http://a --port 1", "handoff daemon x",
                     "handoff daemon -p x", "handoff scan --hci one"] {
            assert!(handoff(&typed(line).unwrap()).is_err(), "{line}");
        }
    }

    #[test]
    fn receivers() {
        let tv = |name: &str, address: &str| Target { name: name.into(), ..Target::parse(address, "test0").unwrap() };
        let found = || vec![tv("Kitchen", "192.0.2.1"), tv("Living room\x1b[2J", "fe80::1")];
        assert_eq!(choose(found(), None, "test0").unwrap().name, "Kitchen");
        assert_eq!(choose(found(), Some("living"), "test0").unwrap().port, 7000);
        assert_eq!(choose(found(), Some("192.0.2.1"), "test0").unwrap().name, "Kitchen");
        assert_eq!(choose(found(), Some("192.0.2.9:80"), "test0").unwrap().port, 80);
        assert_eq!(choose(found(), Some("bath"), "test0"), None);
        assert_eq!(list(&found()), "[1] Kitchen (AirPlay) addr=192.0.2.1:7000 iface=? id=-\n[2] Living room[2J (AirPlay) addr=[fe80::1%test0]:7000 iface=test0 id=-");
    }
}
