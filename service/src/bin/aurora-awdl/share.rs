// SPDX-License-Identifier: GPL-2.0-only
//! What goes through the service: on, off, discover and send. It has the radio, the trust and the list of
//! devices, the same as for the window and the panel.

use std::collections::HashSet;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use awdl::link::{Link, mac_text};
use awdl_ui_core::client::{Client, Result, Stop};
use serde_json::{Value, json};

/// AWDL keeps quiet for a while when it starts
const STARTS_WITHIN: Duration = Duration::from_secs(45);
/// An iPhone has to be woken first, which alone can take 10 s
const LOOK: Duration = Duration::from_secs(20);
/// After the first device that fits: the others answer a little later
const SETTLE: Duration = Duration::from_secs(2);
/// The list is complete if nobody new answers for so long
const LIST_SETTLE: Duration = Duration::from_secs(5);

fn problem<T>(why: impl Into<String>) -> Result<T> {
    Err(Stop::Problem(why.into()))
}

/// Whoever reads it may have seen enough
pub fn say(line: impl std::fmt::Display) {
    if writeln!(std::io::stdout(), "{line}").is_err() {
        std::process::exit(0);
    }
}

pub fn word<'a>(v: &'a Value, name: &str) -> &'a str {
    v[name].as_str().unwrap_or_default()
}

// -------------------------------------------------------------------------------------------- the switch

fn mode_name(mode: &str) -> &'static str {
    match mode {
        "contacts" => "Known Devices Only",
        "everyone" => "Everyone",
        _ => "Off",
    }
}

/// `clock`: the hour and minute here of a Unix time
pub fn summary(state: &Value, clock: impl Fn(i64) -> (i32, i32)) -> String {
    if state["enabled"] != true {
        let why = word(state, "detail");
        return if why.is_empty() { word(state, "status") } else { why }.into();
    }
    let until = state["until"].as_i64().or_else(|| state["until"].as_f64().map(|t| t as i64)).unwrap_or(0);
    let limit = if until == 0 { String::new() } else {
        let (hour, minute) = clock(until);
        format!(" until {hour:02}:{minute:02}, then {}", mode_name(word(state, "lasting_mode")))
    };
    format!("on, as “{}”. Receiving: {}{limit}", word(state, "name"), mode_name(word(state, "receive_mode")))
}

/// What to tell the user
pub fn switch(c: &mut Client, on: bool) -> Result<String> {
    c.call("SetEnabled", json!([on]))?;
    if !on {
        return Ok("AWDL is off".into());
    }
    c.state = c.call("GetState", json!([]))?; // from before the switch it may still say "off"
    wait_until_on(c, true)?;
    Ok(format!("AWDL is {}", summary(&c.state, awdl_ui_core::clock::local)))
}

/// Without an interface it only waits for one: that is there again seconds after a sleep
fn failed(state: &Value) -> bool {
    word(state, "status") == "error"
}

/// `starting`: it was just asked to
fn wait_until_on(c: &mut Client, starting: bool) -> Result<()> {
    let end = Instant::now() + STARTS_WITHIN;
    let mut told = false;
    while c.state["enabled"] != true {
        if !starting && c.state["wanted"] != true {
            return problem("AWDL is turned off. Turn it on: aurora-awdl on");
        }
        if failed(&c.state) || Instant::now() >= end {
            return problem(format!("AWDL did not start: {}", summary(&c.state, |_| (0, 0))));
        }
        if !told {
            eprintln!("Starting AWDL…");
            told = true;
        }
        c.wait(Some(end))?;
        c.there()?;
    }
    Ok(())
}

pub fn status(link: &Link, client: Result<Client>) -> u8 {
    let said = match client {
        Ok(c) => summary(&c.state, awdl_ui_core::clock::local),
        Err(Stop::NotAllowed(why)) => why,
        Err(_) => "not running".into(),
    };
    let name = link.name();
    match link.find() {
        Some(on) => {
            let up = if link.state().up { "up" } else { "down" };
            say(format_args!("interface: {name} (ifindex={})\nstate:     {up}\nmac:       {}\nipv6:      {}", on.index, mac_text(on.mac), on.ipv6));
        }
        None if link.present() => {}
        None => {
            say(format_args!("{name}: not found. {}. “aurora-awdl doctor” says what to do.", link.why_not().0));
            return 1;
        }
    }
    say(format_args!("service:   {}", said));
    let report = link.report();
    if !report.trim().is_empty() {
        say("driver:");
        report.lines().for_each(|line| say(format_args!("  {line}")));
    }
    0
}

// ------------------------------------------------------------------------------------ the devices nearby

fn describe(peer: &Value) -> String {
    let kind = match (word(peer, "model"), word(peer, "kind")) {
        ("", "other" | "computer") => "",
        ("", kind) => kind,
        (model, _) => model,
    };
    let name = word(peer, "name");
    if kind.is_empty() { name.into() } else { format!("{name}  ({kind})") }
}

fn yes(peer: &Value, what: &str) -> bool {
    peer[what] == true
}

/// Print the devices nearby, each as soon as it answers. For `time`, or without: until nobody new does.
pub fn discover(c: &mut Client, time: Option<Duration>) -> Result<u8> {
    wait_until_on(c, false)?;
    c.call("Browse", json!([true]))?; // until we are gone
    let mut told = HashSet::new();
    let mut end = Instant::now() + time.unwrap_or(LOOK);
    loop {
        for p in c.peers.iter().filter(|p| yes(p, "resolved")) {
            if told.insert(word(p, "id").to_string()) {
                if time.is_none() {
                    end = Instant::now() + LIST_SETTLE;
                }
                say(format_args!("{}{}", describe(p), if yes(p, "takes_files") { "" } else { "  takes no files now" }));
            }
        }
        if Instant::now() >= end {
            break;
        }
        c.wait(Some(end))?;
        c.there()?;
    }
    let silent = c.peers.iter().filter(|p| yes(p, "silent")).count();
    if silent > 0 {
        eprintln!("{}", unanswered(silent));
    } else if told.is_empty() {
        eprintln!("No devices found. On an iPhone, iPad or Mac nearby, open AirDrop and let everyone send.");
    }
    Ok(0)
}

fn unanswered(count: usize) -> String {
    let (who, it) = if count == 1 { ("One Apple device is near but doesn’t".into(), "it") } else { (format!("{count} Apple devices are near but don’t"), "them") };
    format!("{who} answer. Unlock {it}, and in AirDrop let everyone send.")
}

/// The devices `want` may mean: those of exactly that name or ID, else those it is a part of
fn matching<'a>(near: &[&'a Value], want: &str) -> Vec<&'a Value> {
    let want = want.to_lowercase();
    let is = |p: &&&Value| [word(p, "name"), word(p, "id")].iter().any(|n| n.to_lowercase() == want);
    let exact: Vec<_> = near.iter().filter(is).copied().collect();
    if !exact.is_empty() {
        return exact;
    }
    let has = |p: &&&Value| format!("{} {} {}", word(p, "name"), word(p, "model"), word(p, "kind")).to_lowercase().contains(&want);
    near.iter().filter(has).copied().collect()
}

#[derive(Debug, PartialEq)]
enum Choice {
    None,
    /// The one, by its name; nobody else can be meant
    Sure(Value),
    /// More that fit may still answer
    Maybe(Vec<Value>),
}

fn choose(peers: &[Value], want: &str) -> Choice {
    let ready: Vec<&Value> = peers.iter().filter(|p| yes(p, "resolved") && yes(p, "takes_files")).collect();
    match &matching(&ready, want)[..] {
        [] => Choice::None,
        [one] if word(one, "name").to_lowercase() == want.to_lowercase() => Choice::Sure((*one).clone()),
        fits => Choice::Maybe(fits.iter().map(|p| (*p).clone()).collect()),
    }
}

fn nobody(peers: &[Value], want: &str) -> String {
    let there: Vec<String> = peers.iter().filter(|p| yes(p, "resolved"))
        .map(|p| format!("{}{}", word(p, "name"), if yes(p, "takes_files") { "" } else { " (takes no files now)" })).collect();
    let who = if want.is_empty() { "No device nearby".into() } else { format!("No device called “{want}” nearby") };
    let who = if there.is_empty() { who } else { format!("{who}. There is: {}", there.join(", ")) };
    match peers.iter().filter(|p| yes(p, "silent")).count() {
        0 => who,
        n => format!("{who}. {}", unanswered(n)),
    }
}

fn find(c: &mut Client, want: &str, time: Duration) -> Result<Value> {
    c.call("Browse", json!([true]))?;
    let end = Instant::now() + time;
    let mut settled = None;
    loop {
        let now = Instant::now();
        match choose(&c.peers, want) {
            Choice::Sure(one) => return Ok(one),
            Choice::Maybe(mut fits) if now >= *settled.get_or_insert(end.min(now + SETTLE)) => {
                return if fits.len() == 1 { Ok(fits.remove(0)) } else { ask(c, fits) };
            }
            Choice::Maybe(_) => {}
            Choice::None => settled = None,
        }
        if now >= end {
            return problem(nobody(&c.peers, want));
        }
        c.wait(Some(settled.unwrap_or(end)))?;
        c.there()?;
    }
}

fn ask(c: &mut Client, mut fits: Vec<Value>) -> Result<Value> {
    let names: Vec<String> = fits.iter().map(describe).collect();
    if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        return problem(format!("More than one device: {}. Pick one with --to NAME", names.join(", ")));
    }
    for (i, name) in names.iter().enumerate() {
        eprintln!("{}  {name}", i + 1);
    }
    loop {
        eprint!("Send to which one? ");
        let Some(line) = c.read_line()?.filter(|l| !l.is_empty()) else { return problem("Nothing sent") };
        if let Some(i) = line.parse::<usize>().ok().filter(|i| (1..=fits.len()).contains(i)) {
            return Ok(fits.swap_remove(i - 1));
        }
    }
}

// ----------------------------------------------------------------------------------------------- sending

/// One line that is written over in a terminal; elsewhere only what is new
struct Progress<W: Write> {
    out: W,
    live: bool,
    last: String,
}

impl<W: Write> Progress<W> {
    fn new(out: W, live: bool) -> Self {
        Progress { out, live, last: String::new() }
    }

    /// `passing`: not worth a line of its own
    fn show(&mut self, text: &str, passing: bool) {
        if text == self.last || (passing && !self.live) {
            return;
        }
        self.last = text.into();
        let _ = if self.live { write!(self.out, "\r\x1b[K{text}") } else { writeln!(self.out, "{text}") };
        let _ = self.out.flush();
    }
}

impl<W: Write> Drop for Progress<W> {
    fn drop(&mut self) {
        if self.live && !self.last.is_empty() {
            let _ = writeln!(self.out);
        }
    }
}

/// Tell how the transfer goes, until it has ended
fn follow(c: &mut Client, id: &str, name: &str) -> Result<u8> {
    let mut line = Progress::new(std::io::stderr(), std::io::stderr().is_terminal());
    loop {
        let known = c.transfer(id).cloned().unwrap_or_default();
        let (done, total) = (known["done"].as_u64().unwrap_or(0), known["total"].as_u64().unwrap_or(0));
        let end = match word(&known, "state") {
            "done" => Some((format!("Sent to {name}"), 0)),
            "declined" => Some((format!("{name} declined"), 1)),
            "cancelled" => Some(("Cancelled".into(), 1)),
            "failed" => Some((format!("Not sent: {}", word(&known, "error")), 1)),
            _ if c.there().is_err() => Some(("Not sent: the service stopped".into(), 1)),
            "waiting" => {
                line.show(&format!("Waiting for {name}…"), false);
                None
            }
            _ => {
                if let Some(part) = (100 * done).checked_div(total) {
                    line.show(&format!("Sending to {name}: {} %", part.min(100)), true);
                }
                None
            }
        };
        if let Some((text, code)) = end {
            line.show(&text, false);
            return Ok(code);
        }
        if c.wait(None) == Err(Stop::Interrupted) {
            c.call("Cancel", json!([id]))?;
            line.show("Cancelled", false);
            return Ok(130);
        }
    }
}

/// Wherever the service looks from. "." and ".." get the names of the folders that they are.
pub fn whole_path(path: PathBuf) -> Result<PathBuf> {
    let there = path.symlink_metadata().and_then(|_| if path.file_name().is_some() { std::path::absolute(&path) } else { path.canonicalize() });
    there.or_else(|_| problem(format!("File not found: {}", path.display())))
}

/// The paths, or a text or link; `title` is what the other device calls that
pub fn send(c: &mut Client, paths: Vec<PathBuf>, text: Option<String>, title: &str, want: &str, time: Option<Duration>) -> Result<u8> {
    wait_until_on(c, false)?;
    let peer = find(c, want, time.unwrap_or(LOOK))?;
    let to = word(&peer, "id");
    let id = match text {
        Some(text) => c.call("SendText", json!([to, text, title]))?.as_str().unwrap_or_default().into(),
        None => c.send_files(to, paths)?,
    };
    follow(c, &id, word(&peer, "name"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(name: &str, model: &str, kind: &str) -> Value {
        json!({"id": format!("id-{name}"), "name": name, "model": model, "kind": kind, "takes_files": true, "resolved": true})
    }

    #[test]
    fn which_device() {
        let all = [device("Anna", "", "phone"), device("Anna’s iPad", "", "tablet"), device("Büro", "Mac14,3", "desktop")];
        let near: Vec<&Value> = all.iter().collect();
        for (want, fits) in [
            ("anna", &[0][..]), // the exact name, though the other has it in it too
            ("ann", &[0, 1]), ("BÜRO", &[2]), ("mac", &[2]), ("tablet", &[1]), ("id-Büro", &[2]), ("", &[0, 1, 2]), ("Otto", &[]),
        ] {
            let fits: Vec<&Value> = fits.iter().map(|i| near[*i]).collect();
            assert_eq!(matching(&near, want), fits, "{want}");
        }
        assert_eq!(choose(&all, "ANNA"), Choice::Sure(all[0].clone()));
        assert_eq!(choose(&all, "büro"), Choice::Sure(all[2].clone()));
        assert_eq!(choose(&all, "mac"), Choice::Maybe(vec![all[2].clone()]));
        assert_eq!(choose(&all, "ann"), Choice::Maybe(all[..2].to_vec()));
        assert_eq!(choose(&all, "Otto"), Choice::None);
    }

    #[test]
    fn nobody_fits() {
        let (mut busy, mut asleep) = (device("Busy", "", "phone"), device("Asleep", "", "phone"));
        busy["takes_files"] = false.into();
        asleep["resolved"] = false.into();
        assert_eq!(choose(&[busy.clone(), asleep.clone()], ""), Choice::None);
        assert_eq!(nobody(&[], ""), "No device nearby");
        assert_eq!(nobody(&[asleep], ""), "No device nearby");
        assert_eq!(nobody(&[device("Anna", "", "phone"), busy], "Otto"), "No device called “Otto” nearby. There is: Anna, Busy (takes no files now)");
        let mut mute = device("", "", "phone");
        (mute["resolved"], mute["silent"]) = (false.into(), true.into());
        assert_eq!(nobody(&[mute.clone()], ""), "No device nearby. One Apple device is near but doesn’t answer. Unlock it, and in AirDrop let everyone send.");
        assert!(nobody(&[mute.clone(), mute], "").ends_with("2 Apple devices are near but don’t answer. Unlock them, and in AirDrop let everyone send."));
    }

    #[test]
    fn progress() {
        for (live, shown) in [(true, "\r\x1b[KWaiting\r\x1b[K5 %\r\x1b[KSent\n"), (false, "Waiting\nSent\n")] {
            let mut out = Vec::new();
            {
                let mut line = Progress::new(&mut out, live);
                line.show("Waiting", false);
                line.show("Waiting", false);
                line.show("5 %", true);
                line.show("Sent", false);
            }
            assert_eq!(String::from_utf8(out).unwrap(), shown);
        }
    }

    #[test]
    fn states() {
        let mut state = json!({"enabled": true, "name": "Aurora Air", "receive_mode": "everyone", "lasting_mode": "contacts", "until": 0});
        assert_eq!(summary(&state, |_| (0, 0)), "on, as “Aurora Air”. Receiving: Everyone");
        state["until"] = 1.into();
        assert_eq!(summary(&state, |_| (9, 5)), "on, as “Aurora Air”. Receiving: Everyone until 09:05, then Known Devices Only");
        assert_eq!(summary(&json!({"enabled": false, "status": "off", "detail": ""}), |_| (0, 0)), "off");
        assert_eq!(summary(&json!({"enabled": false, "status": "error", "detail": "No radio"}), |_| (0, 0)), "No radio");
    }

    #[test]
    fn what_is_worth_waiting_for() {
        for (status, over) in [("starting", false), ("unavailable", false), ("error", true)] {
            assert_eq!(failed(&json!({"status": status})), over, "{status}");
        }
    }

    #[test]
    fn paths() {
        let dir = std::env::temp_dir().canonicalize().unwrap();
        assert_eq!(whole_path(dir.join(".")).unwrap(), dir);
        assert_eq!(whole_path(dir.join("..")).unwrap().file_name(), dir.parent().unwrap().file_name());
        let gone = dir.join("no such file");
        assert_eq!(whole_path(gone.clone()), problem(format!("File not found: {}", gone.display())));
    }
}
