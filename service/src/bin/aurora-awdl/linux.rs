// SPDX-License-Identifier: GPL-2.0-only
//! The command on Linux.

use std::ffi::OsString;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::sync::mpsc::channel;
use std::time::Duration;

use awdl::link::Link;
use awdl_ui_core::bus::arguments;
use awdl_ui_core::client::Teller;

use crate::doctor::{Finding, bad, ok, warn};

#[path = "media.rs"]
mod media;

/// What is still in Python: the shared clipboard
const TOOLS: &str = "/usr/lib/aurora-awdl/tools";
const TOOL_COMMANDS: [&str; 1] = ["clipboard"];
/// TCP for HTTPS, UDP for HTTP/3
const PORT: u16 = 8770;

pub const HELP: &str = "
More, each with a --help of its own:
  aurora-awdl airplay                       Send photos and videos to a TV, or receive them
  aurora-awdl clipboard                     Share the clipboard with your other devices
  aurora-awdl display                       Use an iPad as a second display
  aurora-awdl handoff                       Pass links on, share texts between two Linux computers
";
pub const DRIVER_HINT: &str = "Turn AWDL off and on. If that does not help: sudo dmesg | grep -i awdl";
pub const LOG_HINT: &str = "journalctl -b -u aurora-awdld.service";
pub const RIGHTS_HINT: &str = "Only the person at the screen may. Over SSH, use sudo";

pub fn other_command(args: &[OsString]) -> Option<ExitCode> {
    let mut words = args.iter().filter_map(|a| a.to_str());
    let word = loop {
        match words.next()? {
            "-i" | "--interface" => drop(words.next()),
            option if option.starts_with('-') => {}
            word => break word,
        }
    };
    if matches!(word, "airplay" | "display" | "handoff") {
        return Some(media::run(args));
    }
    if !TOOL_COMMANDS.contains(&word) {
        return None;
    }
    let e = Command::new(TOOLS).args(args).exec(); // comes back only if it did not work
    eprintln!("aurora-awdl: {word} is not installed here: {TOOLS}: {}", awdl::Error::from(e));
    Some(ExitCode::FAILURE)
}

/// Signals that come to `wait` and no longer end us. Has to come before any other thread is started: each
/// gets the mask of the one that starts it.
pub struct Signals(libc::sigset_t);

impl Signals {
    pub fn hold(which: &[libc::c_int]) -> Signals {
        // SAFETY: the set is made by sigemptyset, and lives until after the calls
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for signal in which {
                libc::sigaddset(&mut set, *signal);
            }
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            Signals(set)
        }
    }

    pub fn wait(&self) {
        let mut signal = 0;
        // SAFETY: as above
        while unsafe { libc::sigwait(&self.0, &mut signal) } != 0 {}
    }

    /// The same, but no longer than that. True if one came.
    pub fn wait_for(&self, time: Duration) -> bool {
        let time = libc::timespec { tv_sec: time.as_secs() as _, tv_nsec: time.subsec_nanos() as _ };
        // SAFETY: as above; it wants no details of the signal
        unsafe { libc::sigtimedwait(&self.0, std::ptr::null_mut(), &time) > 0 }
    }
}

/// Ctrl-C ends what the client waits for. Again: ends us at once.
pub fn on_interrupt(tell: Teller) {
    let signals = Signals::hold(&[libc::SIGINT]);
    std::thread::spawn(move || {
        signals.wait();
        tell.interrupt();
        signals.wait();
        std::process::exit(130);
    });
}

// -------------------------------------------------------------------------------------------- the doctor

/// Its exit code and output, if there is such a program
fn output(command: &[&str]) -> Option<(i32, String)> {
    let out = Command::new(command[0]).args(&command[1..]).stdin(Stdio::null()).output().ok()?;
    Some((out.status.code()?, String::from_utf8_lossy(&out.stdout).into()))
}

pub fn no_service(link: &Link) -> Finding {
    let systemctl = |what| output(&["systemctl", what, "aurora-awdld.service"]).is_some_and(|(code, _)| code == 0);
    if !systemctl("cat") {
        bad("The AWDL service is not installed", "sudo ./install.sh from a checkout, see the README")
    } else if !systemctl("is-enabled") {
        bad("The AWDL service is not enabled", "sudo systemctl enable --now aurora-awdld.service")
    } else if link.present() {
        bad("The AWDL service is not running", LOG_HINT)
    } else {
        ok(format!("The AWDL service is installed, and starts once {} is there", link.name()))
    }
}

pub fn others(link: &Link) -> Vec<Finding> {
    let root = Path::new("/");
    let (powered, firewalld) = ask_the_bus();
    let mut out = Vec::new();
    out.extend(network_manager(link.name(), link.state().index, root));
    out.push(bluetooth(powered, root));
    // SAFETY: it only says who we are
    out.extend(firewall(firewalld, root, unsafe { libc::geteuid() } == 0, output));
    out
}

fn network_manager(name: &str, index: u32, root: &Path) -> Option<Finding> {
    let told = || fs::read_to_string(root.join(format!("run/udev/data/n{index}"))).unwrap_or_default().contains("NM_UNMANAGED=1");
    (index != 0 && root.join("run/NetworkManager").exists() && !told()).then(|| warn(
        format!("NetworkManager may take {name} for a network of its own"),
        "The rule /etc/udev/rules.d/80-centauri-awdl.rules keeps it away: run install.sh again, then restart"))
}

/// What only the system bus knows: whether Bluetooth is on, and whether firewalld runs
fn ask_the_bus() -> (Option<bool>, bool) {
    let (tx, rx) = channel();
    std::thread::spawn(move || tx.send(zbus::block_on(async {
        let Ok(bus) = zbus::Connection::system().await else { return (None, false) };
        let owned = async |name: &str| {
            let dbus = "org.freedesktop.DBus";
            let said = bus.call_method(Some(dbus), "/org/freedesktop/DBus", Some(dbus), "NameHasOwner", &(name,)).await;
            said.is_ok_and(|m| arguments(&m).first().is_some_and(|v| *v == true))
        };
        let firewalld = owned("org.fedoraproject.FirewallD1").await;
        if !owned("org.bluez").await {
            return (None, firewalld);
        }
        let said = bus.call_method(Some("org.bluez"), "/", Some("org.freedesktop.DBus.ObjectManager"), "GetManagedObjects", &()).await;
        let things = said.map(|m| arguments(&m).into_iter().next().unwrap_or_default()).unwrap_or_default();
        let adapters = things.as_object().into_iter().flat_map(|o| o.values()).filter_map(|t| t.get("org.bluez.Adapter1")?["Powered"].as_bool());
        (adapters.reduce(|a, b| a || b), firewalld)
    })));
    rx.recv_timeout(Duration::from_secs(5)).unwrap_or_default()
}

/// Bluetooth wakes devices nearby and hears when they look for us
fn bluetooth(powered: Option<bool>, root: &Path) -> Finding {
    let without = "devices nearby are not woken and may not show up";
    let adapter = fs::read_dir(root.join("sys/class/bluetooth"))
        .is_ok_and(|d| d.flatten().any(|e| e.file_name().as_encoded_bytes().starts_with(b"hci")));
    match powered {
        _ if !adapter => bad(format!("No Bluetooth adapter: {without}"), "sudo dmesg | grep -i bluetooth"),
        Some(false) => bad(format!("Bluetooth is off: {without}"), "bluetoothctl power on"),
        Some(true) => ok("Bluetooth is on"),
        None => ok("Bluetooth is there"),
    }
}

/// Others connect to us, also when we send nothing: a firewall has to let them in.
fn firewall(firewalld: bool, root: &Path, admin: bool, run: impl Fn(&[&str]) -> Option<(i32, String)>) -> Vec<Finding> {
    let mut out = Vec::new();
    let on = |text: String| text.replace(' ', "").contains("ENABLED=yes");
    let ufw = fs::read_to_string(root.join("etc/ufw/ufw.conf")).is_ok_and(on);
    let may_be = |hint: &str| format!("If nothing arrives here:\n{hint}");
    if ufw {
        let hint = format!("sudo ufw allow in on awdl0 to any port {PORT}\nsudo ufw allow in on awdl0 to any port 5353 proto udp");
        out.push(match fs::read_to_string(root.join("etc/ufw/user6.rules")) {
            Err(_) => warn("The firewall ufw is on, and only root sees its rules", may_be(&hint)),
            Ok(rules) if rules.contains("awdl0") || rules.contains(&format!("--dport {PORT}")) => ok("The firewall ufw lets AWDL in"),
            Ok(_) => bad("The firewall ufw keeps others out: nothing can arrive", hint),
        });
    }
    if firewalld {
        let codes = ["tcp", "udp"].map(|p| run(&["firewall-cmd", &format!("--query-port={PORT}/{p}")]).map(|(code, _)| code));
        let hint = format!("sudo firewall-cmd --permanent --add-port={PORT}/tcp --add-port={PORT}/udp --add-service=mdns\nsudo firewall-cmd --reload");
        out.push(if codes == [Some(0), Some(0)] {
            ok("The firewall firewalld lets AWDL in")
        } else if codes.contains(&Some(1)) {
            bad("The firewall firewalld keeps others out: nothing can arrive", hint)
        } else {
            warn("The firewall firewalld is on, and does not tell us its rules", may_be(&hint))
        });
    }
    if !out.is_empty() {
        return out;
    }
    let rules = if admin { run(&["nft", "list", "ruleset"]).map(|r| r.1).unwrap_or_default() } else { String::new() };
    let drops = rules.lines().any(|l| l.contains("hook input") && l.contains("policy drop"));
    vec![if drops && !rules.contains("awdl0") && !rules.contains(&PORT.to_string()) {
        warn("A firewall drops what comes in, and has no rule for AWDL", format!("Let in TCP and UDP {PORT} and UDP 5353 on awdl0"))
    } else {
        ok("No firewall (ufw, firewalld) is on")
    }]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::State::{self, *};

    /// Gone when this is dropped
    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> TempDir {
            let dir = std::env::temp_dir().join(format!("awdl-doctor-{}", awdl::util::token_hex(8)));
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn put(root: &Path, name: &str, text: &str) {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn none(_: &[&str]) -> Option<(i32, String)> {
        None
    }

    fn states(found: &[Finding]) -> Vec<State> {
        found.iter().map(|f| f.state).collect()
    }

    #[test]
    fn firewalls() {
        let dir = TempDir::new();
        let root = dir.path();
        assert_eq!(states(&firewall(false, root, false, none)), [Ok]);
        put(root, "etc/ufw/ufw.conf", "ENABLED=no\n");
        assert_eq!(states(&firewall(false, root, false, none)), [Ok]);
        put(root, "etc/ufw/ufw.conf", "# on\nENABLED = yes\n");
        assert_eq!(states(&firewall(false, root, false, none)), [Warn]);
        put(root, "etc/ufw/user6.rules", "-A ufw6-user-input -p tcp --dport 22 -j ACCEPT\n");
        assert_eq!(states(&firewall(false, root, false, none)), [Bad]);
        put(root, "etc/ufw/user6.rules", "-A ufw6-user-input -i awdl0 -p tcp --dport 8770 -j ACCEPT\n");
        assert_eq!(states(&firewall(false, root, false, none)), [Ok]);
        for (code, state) in [(Some(0), Ok), (Some(1), Bad), (Some(252), Warn), (None, Warn)] {
            let run = |c: &[&str]| { assert_eq!(c[0], "firewall-cmd"); code.map(|c| (c, String::new())) };
            assert_eq!(states(&firewall(true, root, false, run)), [Ok, state], "{code:?}");
        }
    }

    #[test]
    fn rules_of_nftables() {
        let dir = TempDir::new();
        let rules = |text: &'static str| move |_: &[&str]| Some((0, text.to_string()));
        let drops = "chain input {\n type filter hook input priority filter; policy drop;\n}";
        assert_eq!(states(&firewall(false, dir.path(), true, rules(drops))), [Warn]);
        assert_eq!(states(&firewall(false, dir.path(), false, rules(drops))), [Ok], "only root sees them");
        assert_eq!(states(&firewall(false, dir.path(), true, rules("hook input policy drop\niifname awdl0 accept"))), [Ok]);
        assert_eq!(states(&firewall(false, dir.path(), true, rules("hook input policy accept"))), [Ok]);
    }

    #[test]
    fn network_managers() {
        let dir = TempDir::new();
        assert_eq!(network_manager("awdl0", 3, dir.path()), None);
        fs::create_dir_all(dir.path().join("run/NetworkManager")).unwrap();
        assert_eq!(network_manager("awdl0", 3, dir.path()).unwrap().state, Warn);
        assert_eq!(network_manager("awdl0", 0, dir.path()), None);
        put(dir.path(), "run/udev/data/n3", "I:12\nE:NM_UNMANAGED=1\n");
        assert_eq!(network_manager("awdl0", 3, dir.path()), None);
    }

    #[test]
    fn adapters() {
        let dir = TempDir::new();
        assert_eq!(bluetooth(Some(true), dir.path()).state, Bad);
        fs::create_dir_all(dir.path().join("sys/class/bluetooth/hci0")).unwrap();
        for (powered, state) in [(Some(true), Ok), (Some(false), Bad), (None, Ok)] {
            assert_eq!(bluetooth(powered, dir.path()).state, state);
        }
    }

    #[test]
    fn commands_in_python() {
        let to = |line: &str| other_command(&line.split_whitespace().map(OsString::from).collect::<Vec<_>>()).is_some();
        assert!(!to("send clipboard") && !to("") && !to("-i airplay status"));
    }
}
