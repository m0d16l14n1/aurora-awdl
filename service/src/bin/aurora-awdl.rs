// SPDX-License-Identifier: GPL-2.0-only
//! The `aurora-awdl` command: sends, looks for devices and turns AWDL on and off, all through the service, so
//! it needs no rights of its own. And it finds out why something does not work.

use std::ffi::OsString;
use std::io::{IsTerminal, Read};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use awdl::link::{INTERFACE, Link};
use awdl_ui_core::client::{Client, Stop};

#[path = "aurora-awdl/doctor.rs"]
mod doctor;
#[path = "aurora-awdl/share.rs"]
mod share;
#[cfg_attr(windows, path = "aurora-awdl/windows.rs")]
#[cfg_attr(target_os = "linux", path = "aurora-awdl/linux.rs")]
mod system;

const HELP: &str = "\
aurora-awdl: share files with iPhones, iPads, Macs and other computers nearby

  aurora-awdl send FILE... [--to NAME]      Send files and folders
  aurora-awdl send --text TEXT [--to NAME]  Send a text or a link; - takes it from standard input
  aurora-awdl discover                      List the devices nearby
  aurora-awdl on                            Turn AWDL on
  aurora-awdl off                           Turn AWDL off
  aurora-awdl status                        What it is doing
  aurora-awdl doctor                        Find out why it does not work, and what to do about it

      --to NAME          The device: its name, or a part of it. Without, it asks if there are several
  -t, --timeout SECONDS  How long to look for devices (until nobody new answers, 20 at most for the first)
  -i, --interface NAME   The AWDL interface, for status and doctor (awdl0)
  -V, --version          Which version this is
";

#[derive(Debug, PartialEq)]
enum Command {
    Switch(bool),
    Status,
    Doctor,
    Discover { time: Option<Duration> },
    Send { paths: Vec<PathBuf>, text: Option<String>, to: String, time: Option<Duration> },
}

#[derive(Debug, PartialEq)]
struct Wanted {
    interface: String,
    command: Command,
}

/// None if only the help or the version was wanted
fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Option<Wanted>, String> {
    let (mut interface, mut words) = (INTERFACE.to_string(), Vec::new());
    let (mut time, mut to, mut text) = (None, None, None);
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let plain = arg.to_string_lossy(); // a file may have a name that is no text
        let (name, given) = match plain.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
            _ => (&*plain, None),
        };
        let has_value = given.is_some();
        let mut value = || given.clone().or_else(|| args.next().map(|a| a.to_string_lossy().into())).ok_or_else(|| format!("{name} needs a value"));
        match name {
            "-i" | "--interface" => interface = value()?,
            "--to" => to = Some(value()?),
            "--text" => text = Some(value()?),
            "-t" | "--timeout" => {
                let given = value()?;
                time = Some(given.parse().ok().and_then(|s| Duration::try_from_secs_f64(s).ok()).ok_or(format!("{name}: {given} is no time"))?);
            }
            "-h" | "--help" if !has_value => {
                print!("{HELP}{}", system::HELP);
                return Ok(None);
            }
            "-V" | "--version" if !has_value => {
                println!("aurora-awdl {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--" => words.extend(args.by_ref()),
            "-v" | "--verbose" => return Err(format!("{name} is gone: the service writes the log, and aurora-awdld has the option")),
            "--direct" => return Err("--direct is gone: everything goes through the service now".into()),
            "receive" if words.is_empty() => return Err("receive is gone: the service receives while AWDL is on (“aurora-awdl on”), from whom the AWDL window says".into()),
            _ if name.starts_with('-') && name.len() > 1 => return Err(format!("There is no option {name}")),
            _ => words.push(arg.clone()),
        }
    }
    if words.is_empty() {
        return Err("What to do is missing".into());
    }
    let word = words.remove(0);
    let word = word.to_string_lossy();
    let command = match &*word {
        "on" => Command::Switch(true),
        "off" => Command::Switch(false),
        "status" => Command::Status,
        "doctor" => Command::Doctor,
        "discover" => Command::Discover { time },
        "send" => {
            if words.is_empty() == text.is_none() {
                return Err("send: name the files, or a text with --text".into());
            }
            let paths = words.drain(..).map(PathBuf::from).collect();
            Command::Send { paths, text: text.take(), to: to.take().unwrap_or_default(), time }
        }
        _ => return Err(format!("There is no command {word}")),
    };
    if let Some(more) = words.first() {
        return Err(format!("{word}: what is {} for?", more.to_string_lossy()));
    }
    if to.is_some() || text.is_some() {
        return Err(format!("{word} does not send anything: --to and --text go with send"));
    }
    Ok(Some(Wanted { interface, command }))
}

/// The usual service, or the one of a test: "session" (bus), or the path of a pipe
fn backend() -> String {
    std::env::var("AURORA_AWDL_BUS").ok().filter(|b| b == "session" || b.contains(['/', '\\'])).unwrap_or_default()
}

/// The service; if it is not there, what to do about that
fn connect(link: &Link) -> Result<Client, Stop> {
    Client::connect(&backend(), system::on_interrupt).map_err(|stop| match stop {
        Stop::Problem(_) => {
            let why = if link.present() { "The AWDL service (aurora-awdld) is not running".into() } else { link.why_not().0 };
            Stop::Problem(format!("{why}. “aurora-awdl doctor” says what to do"))
        }
        Stop::NotAllowed(why) => Stop::NotAllowed(format!("{why}. {}", system::RIGHTS_HINT)),
        stop => stop,
    })
}

fn run(wanted: Wanted) -> Result<u8, Stop> {
    let link = Link::new(&wanted.interface);
    match wanted.command {
        Command::Doctor => {
            let found = doctor::examine(&link, connect(&link));
            share::say(doctor::report(&found));
            Ok(found.iter().any(|f| f.state == doctor::State::Bad).into())
        }
        Command::Status => Ok(share::status(&link, connect(&link))),
        Command::Switch(on) => {
            share::say(share::switch(&mut connect(&link)?, on)?);
            Ok(0)
        }
        Command::Discover { time } => share::discover(&mut connect(&link)?, time),
        Command::Send { paths, text, to, time } => {
            // Before anything waits: where they are does not change with the service
            let paths = paths.into_iter().map(share::whole_path).collect::<Result<_, _>>()?;
            let text = match text.as_deref() {
                Some("-") => {
                    if std::io::stdin().is_terminal() {
                        eprintln!("The text, then Ctrl-D:");
                    }
                    let mut all = String::new();
                    std::io::stdin().read_to_string(&mut all).map_err(|_| Stop::Problem("That is no text".into()))?;
                    Some(all)
                }
                _ => text,
            };
            share::send(&mut connect(&link)?, paths, text, "", &to, time)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if let Some(done) = system::other_command(&args) {
        return done;
    }
    let wanted = match parse(args) {
        Ok(Some(wanted)) => wanted,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aurora-awdl: {e}. --help says what there is.");
            return ExitCode::from(2);
        }
    };
    match run(wanted) {
        Ok(code) => code.into(),
        Err(Stop::Interrupted) => 130.into(),
        Err(Stop::Problem(why) | Stop::NotAllowed(why)) => {
            eprintln!("aurora-awdl: {why}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(line: &str) -> Result<Option<Wanted>, String> {
        parse(line.split_whitespace().map(OsString::from))
    }

    #[test]
    fn command_lines() {
        let send = |paths: &[&str], text: Option<&str>, to: &str, time: Option<f64>| Command::Send {
            paths: paths.iter().map(PathBuf::from).collect(), text: text.map(String::from), to: to.into(), time: time.map(Duration::from_secs_f64),
        };
        for (line, command) in [
            ("on", Command::Switch(true)), ("off", Command::Switch(false)), ("status", Command::Status), ("doctor", Command::Doctor),
            ("discover", Command::Discover { time: None }), ("discover -t 2.5", Command::Discover { time: Some(Duration::from_millis(2500)) }),
            ("send a b --to Anna", send(&["a", "b"], None, "Anna", None)), ("send --to=Anna a --timeout=3 b", send(&["a", "b"], None, "Anna", Some(3.0))),
            ("--to Anna send --text -", send(&[], Some("-"), "Anna", None)), ("send -- -t --to", send(&["-t", "--to"], None, "", None)),
        ] {
            assert_eq!(said(line).unwrap().unwrap(), Wanted { interface: "awdl0".into(), command }, "{line}");
        }
        assert_eq!(said("-i test0 status").unwrap().unwrap().interface, "test0");
        for line in ["", "-i", "fly", "send", "send a --text b", "on now", "discover -t soon", "discover -t -1", "discover -t inf", "status --to Anna",
                     "send a --fast", "--fast=1 send a"] {
            assert!(said(line).is_err(), "{line}");
        }
        // Of the version before this one
        for line in ["receive", "receive --dir x", "-v status", "--verbose on", "send --direct a"] {
            assert!(said(line).unwrap_err().contains(" is gone: "), "{line}");
        }
    }
}
