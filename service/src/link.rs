// SPDX-License-Identifier: GPL-2.0-only
//! The AWDL interface: turning it on and off, our address and the neighbours on it, and what the Wi-Fi
//! driver tells and takes beside that. `link/linux.rs` and `link/windows.rs` have the parts of each system.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::mdns::{self, Mdns, ServiceRecord};
use crate::tlv::Heard;
use crate::util::{Event, Lock, unhex};
use crate::{Error, Result};

#[cfg(target_os = "linux")]
#[path = "link/linux.rs"]
mod system;
#[cfg(windows)]
#[path = "link/windows.rs"]
mod system;

pub const INTERFACE: &str = "awdl0";
/// A device the driver heard within this time is nearby
const HEARD_WITHIN: u32 = 30_000; // ms
/// While a Wi-Fi scan holds the radio, the interface cannot come up
const BUSY_TRIES: usize = 15;
const BUSY_PAUSE: Duration = Duration::from_secs(1);
/// Neighbours kept: anyone on the link can make up addresses
const MAX_NEIGHBORS: usize = 1024;

// ------------------------------------------------------------------------------------------ addresses

pub type Mac = [u8; 6];

pub fn parse_mac(text: &str) -> Option<Mac> {
    let mut out = [0; 6];
    let mut parts = text.trim().split(':');
    for byte in &mut out {
        let part = parts.next().filter(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))?;
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

pub fn mac_text(mac: Mac) -> String {
    mac.map(|b| format!("{b:02x}")).join(":")
}

/// The address a device with this MAC gives itself on a link (RFC 4291, modified EUI-64)
pub fn link_local(mac: Mac) -> Ipv6Addr {
    let [a, b, c, d, e, f] = mac;
    Ipv6Addr::from([0xfe, 0x80, 0, 0, 0, 0, 0, 0, a ^ 2, b, c, 0xff, 0xfe, d, e, f])
}

/// The other way round; nothing for an address that was made in another way
pub fn mac_of(ip: Ipv6Addr) -> Option<Mac> {
    match ip.octets() {
        [0xfe, 0x80, 0, 0, 0, 0, 0, 0, a, b, c, 0xff, 0xfe, d, e, f] => Some([a ^ 2, b, c, d, e, f]),
        _ => None,
    }
}

// --------------------------------------------------------------------------------------- the interface

#[derive(Clone, Debug, PartialEq)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    pub mac: Mac,
    pub ipv6: Ipv6Addr,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct State {
    /// 0: there is no such interface
    pub index: u32,
    /// Turned on
    pub up: bool,
    /// The driver runs it
    pub carrier: bool,
}

/// What the system and the driver do for us. The errors are theirs.
pub(crate) trait System: Send + Sync {
    fn find(&self) -> Option<Interface>;
    fn state(&self) -> State;
    fn why_not(&self) -> (String, String);
    fn set_up(&self, on: bool) -> io::Result<()>;
    /// Keep the system from sending anything of its own over the interface when it comes up
    fn silence(&self, on: bool);
    fn set_address(&self, on: &Interface) -> io::Result<()>;
    /// The address can be bound to
    fn usable(&self, on: &Interface) -> bool;
    fn set_host(&self, label: &str) -> io::Result<()>;
    fn set_services(&self, tlvs: &[u8]) -> io::Result<()>;
    fn peers(&self) -> Vec<Mac>;
    fn services(&self) -> Vec<Heard>;
    fn sessions(&self) -> Option<u64>;
    /// It is there, though perhaps we may not look at it
    fn present(&self) -> bool {
        self.state().index != 0
    }
    /// What else it has to say, for people
    fn report(&self) -> String {
        String::new()
    }
}

pub struct Link {
    name: String,
    system: Box<dyn System>,
}

impl Link {
    pub fn new(name: &str) -> Link {
        Self::on(name, Box::new(system::Ours::new(name)))
    }

    pub(crate) fn on(name: &str, system: Box<dyn System>) -> Link {
        Link { name: name.into(), system }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn find(&self) -> Option<Interface> {
        self.system.find()
    }

    pub fn state(&self) -> State {
        self.system.state()
    }

    /// It is there, though perhaps only the service may look at it
    pub fn present(&self) -> bool {
        self.system.present()
    }

    /// Why there is no such interface, and what to do about it
    pub fn why_not(&self) -> (String, String) {
        self.system.why_not()
    }

    fn turn_on(&self, cancel: &Event) -> Result<()> {
        for left in (0..BUSY_TRIES).rev() {
            match self.system.set_up(true) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::ResourceBusy && left > 0 => {
                    log::info!("{} is busy (a Wi-Fi scan): trying again", self.name);
                    if cancel.wait(BUSY_PAUSE) {
                        return Err(Error::Cancelled);
                    }
                }
                Err(e) => return Err(Error::bad(format!("{} could not be turned on: {e}", self.name))),
            }
        }
        unreachable!("the last try returns")
    }

    /// Turn it on, with our address on it
    pub fn up(&self, cancel: &Event) -> Result<Interface> {
        let gone = || Error::bad(self.why_not().0);
        self.find().ok_or_else(gone)?;
        self.turn_on(cancel)?;
        let found = self.find().ok_or_else(gone)?;
        if let Err(e) = self.system.set_address(&found) {
            log::warn!("{} on {}: {e}", found.ipv6, self.name);
        }
        // Until the system has made sure that nobody else has the address, nothing can be bound to it
        let began = Instant::now();
        while !self.system.usable(&found) {
            if began.elapsed() > Duration::from_secs(4) {
                log::warn!("{} on {} is still not usable", found.ipv6, self.name);
                break;
            }
            if cancel.wait(Duration::from_millis(100)) {
                return Err(Error::Cancelled);
            }
        }
        Ok(found)
    }

    /// The same for a program without the rights to it: if the service has it on already, it stays as it is
    pub fn ready(&self) -> Result<Interface> {
        match self.find().filter(|on| self.state().up && self.system.usable(on)) {
            Some(on) => Ok(on),
            None => self.up(&Event::default()),
        }
    }

    /// Turn it off, which ends AWDL in the driver and in the firmware
    pub fn down(&self) {
        if let Err(e) = self.system.set_up(false) {
            log::warn!("{} could not be turned off: {e}", self.name);
        }
    }

    /// Begin a session with nothing in it for a while: those are the ones others answered. Only if the
    /// interface is off, and so the session is ours to begin.
    pub fn quiet_start(&self, time: Duration, cancel: &Event) -> Result<()> {
        if time.is_zero() || self.state().up {
            return Ok(());
        }
        self.set_services(&[]);
        self.set_host("aurora");
        self.system.silence(true);
        let on = self.turn_on(cancel);
        if on.is_ok() {
            log::info!("Quiet AWDL start: nothing published for {} s", time.as_secs());
            cancel.wait(time);
        }
        self.system.silence(false);
        on
    }

    // ------------------------------------------------------------------------------------- the driver

    /// Our name in AWDL's own frames
    pub fn set_host(&self, label: &str) -> bool {
        self.told("name", self.system.set_host(label))
    }

    /// Our services in there (see tlv.rs); none: take them out
    pub fn set_services(&self, tlvs: &[u8]) -> bool {
        self.told("services", self.system.set_services(tlvs))
    }

    fn told(&self, what: &str, result: io::Result<()>) -> bool {
        if let Err(e) = &result {
            log::debug!("The driver of {} did not take our {what}: {e}", self.name);
        }
        result.is_ok()
    }

    /// The devices the driver hears now
    pub fn peers(&self) -> Vec<Mac> {
        self.system.peers()
    }

    /// The services in their frames
    pub fn services(&self) -> Vec<Heard> {
        self.system.services()
    }

    /// How many sessions there were so far
    pub fn sessions(&self) -> Option<u64> {
        self.system.sessions()
    }

    /// What the driver says about itself, line by line; nothing without the right to ask it
    pub fn report(&self) -> String {
        self.system.report()
    }
}

// ------------------------------------------------------------------------------------- the neighbours

#[derive(Default)]
struct Known {
    /// For addresses that do not have the MAC in them
    learned: HashMap<Ipv6Addr, Mac>,
    done: HashSet<Ipv6Addr>,
}

/// Permanent neighbour entries. A Mac does not answer when we ask for its MAC: without an entry its
/// connections to us never get an answer (178 of them in one run).
pub struct Neighbors {
    on: Interface,
    known: Arc<Mutex<Known>>,
    _learner: Option<system::Learner>,
}

impl Neighbors {
    pub fn start(on: &Interface) -> Neighbors {
        let known = Arc::<Mutex<Known>>::default();
        let (own, table) = (on.clone(), known.clone());
        let learner = system::Learner::start(on, Box::new(move |ip, mac| {
            let mut known = table.hold();
            if known.learned.get(&ip) == Some(&mac) {
                return;
            }
            if known.learned.len() >= MAX_NEIGHBORS {
                known.learned.clear();
            }
            known.learned.insert(ip, mac);
            drop(known);
            if mac_of(ip) != Some(mac) {
                log::info!("The address of the device {} is {ip}", mac_text(mac));
                enter(&own, ip, mac);
            }
        }));
        let learner = learner.map_err(|e| log::debug!("No learning of neighbours on {}: {e}", on.name)).ok();
        Neighbors { on: on.clone(), known, _learner: learner }
    }

    /// We are going to talk to this address
    pub fn know(&self, ip: Ipv6Addr) {
        let mut known = self.known.hold();
        if known.done.contains(&ip) {
            return;
        }
        let Some(mac) = known.learned.get(&ip).copied().or_else(|| mac_of(ip)).or_else(|| system::neighbor(&self.on, ip)) else { return };
        if known.done.len() >= MAX_NEIGHBORS {
            known.done.clear();
        }
        known.done.insert(ip);
        drop(known);
        enter(&self.on, ip, mac);
    }

    /// Enter them all again the next time: a new session began
    pub fn again(&self) {
        self.known.hold().done.clear();
    }
}

impl mdns::Listener for Neighbors {
    fn source(&self, ip: Ipv6Addr) {
        self.know(ip);
    }
}

/// Look for services of these types on this interface, for so long. What was found of the first one, with
/// its devices entered as neighbours: the next thing is a connection to one of them.
pub fn look(on: &Interface, types: &[&str], time: Duration) -> Result<Vec<ServiceRecord>> {
    let neighbors = Arc::new(Neighbors::start(on));
    let mdns = Mdns::start(mdns::Core::new(&on.name, types, Duration::ZERO), on.index, neighbors.clone())?;
    let end = Instant::now() + time;
    loop {
        types.iter().for_each(|t| mdns.ask(t));
        let left = end.saturating_duration_since(Instant::now());
        std::thread::sleep(left.min(Duration::from_millis(800)));
        if left <= Duration::from_millis(800) {
            break;
        }
    }
    let found = types.first().map(|t| mdns.services(t)).unwrap_or_default();
    found.iter().filter_map(|s| s.ipv6).for_each(|ip| neighbors.know(ip));
    Ok(found)
}

fn enter(on: &Interface, ip: Ipv6Addr, mac: Mac) {
    if let Err(e) = system::set_neighbor(on, ip, mac) {
        log::debug!("Neighbour {ip} ({}) on {}: {e}", mac_text(mac), on.name);
    }
}

// --------------------------------------------------------------------------------------- new sessions

/// What to do now about our services
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Services {
    TakeOut,
    PutBack,
}

/// Others answer a session that began with nothing in it and then got our services; not one that began
/// with them in place. The driver begins a new one on its own, for one after a sleep. So whenever that
/// happens our services go out, and come back after a while.
pub struct SessionWatch {
    quiet: Duration,
    sessions: Option<u64>,
    slept: Duration,
    until: Option<Instant>,
}

impl SessionWatch {
    pub fn new(quiet: Duration, sessions: Option<u64>, slept: Duration) -> Self {
        SessionWatch { quiet, sessions, slept, until: None }
    }

    /// `sessions` as the driver counts them, and how long the computer has slept in all
    pub fn look(&mut self, sessions: Option<u64>, slept: Duration, now: Instant) -> Option<Services> {
        let new = matches!((sessions, self.sessions), (Some(now), Some(before)) if now > before);
        let nap = slept.saturating_sub(self.slept);
        self.sessions = sessions.or(self.sessions);
        self.slept = slept;
        if (new || nap > Duration::from_secs(2)) && !self.quiet.is_zero() {
            let first = self.until.is_none();
            self.until = Some(now + self.quiet);
            if first {
                let why = if new { "A new AWDL session".into() } else { format!("Back after {} s of sleep", nap.as_secs()) };
                log::info!("{why}: nothing published for {} s", self.quiet.as_secs());
                return Some(Services::TakeOut);
            }
        }
        if self.until.is_some_and(|until| now >= until) {
            self.until = None;
            log::info!("Publishing the services again in this AWDL session");
            return Some(Services::PutBack);
        }
        None
    }
}

// ----------------------------------------------------------------------- the driver's files, on Linux

/// The devices in its "awdl_peers", those heard lately
pub fn parse_peers(text: &str) -> Vec<Mac> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.strip_prefix("seq ").unwrap_or(line);
        let Some((mac, rest)) = line.split_at_checked(17) else { continue };
        let word = |c: char| c.is_alphanumeric() || c == '_';
        let Some(mac) = parse_mac(mac).filter(|m| *m != [0xff; 6] && !rest.starts_with(word)) else { continue };
        let age = rest.rsplit_once("age_ms=").and_then(|(_, n)| n.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok());
        if age.is_none_or(|age: u64| age <= HEARD_WITHIN.into()) && !out.contains(&mac) {
            out.push(mac);
        }
    }
    out
}

/// The records in its "awdl_services"
pub fn parse_services(text: &str) -> Vec<Heard> {
    let record = |line: &str| {
        let fields: HashMap<&str, &str> = line.split_whitespace().filter_map(|w| w.split_once('=')).collect();
        let field = |name| fields.get(name).copied().unwrap_or_default();
        Some(Heard {
            mac: parse_mac(field("mac"))?, host: Some(field("arpa")).filter(|h| *h != "-").unwrap_or_default().into(),
            kind: field("type").parse().ok()?, name: unhex(field("name"))?, data: unhex(field("rdata"))?,
        })
    };
    text.lines().filter_map(record).collect()
}

/// A "name=value" in its "awdl_status"
pub fn status_number(text: &str, name: &str) -> Option<u64> {
    let value = text.split_whitespace().find_map(|w| w.strip_prefix(name)?.strip_prefix('='))?;
    value.strip_prefix("0x").map_or_else(|| value.parse().ok(), |hex| u64::from_str_radix(hex, 16).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let mac = parse_mac("02:00:5E:00:00:01").unwrap();
        assert_eq!(link_local(mac).to_string(), "fe80::5eff:fe00:1");
        assert_eq!(mac_of(link_local(mac)), Some(mac));
        assert_eq!(mac_text(mac), "02:00:5e:00:00:01");
        assert_eq!(mac_of("fe80::1".parse().unwrap()), None);
        for bad in ["", "02:00:5e:00:00", "02:00:5e:00:00:01:02", "02:00:5e:00:00:+1", "2:0:5e:0:0:1"] {
            assert_eq!(parse_mac(bad), None);
        }
    }

    #[test]
    fn peers_of_the_driver() {
        let text = "02:00:5e:00:00:01 ring=27 sub=5860 comp=5860\nseq 02:00:5e:00:00:02 age_ms=102 differs 149/128\n\
                    seq 02:00:5e:00:00:04 age_ms=77345 differs 149/128\nseq 02:00:5e:00:00:01 age_ms=12 differs 149/128\n\
                    ff:ff:ff:ff:ff:ff ring=1\n6,6,6,6,149,149\n";
        assert_eq!(parse_peers(text), [[2, 0, 0x5e, 0, 0, 1], [2, 0, 0x5e, 0, 0, 2]]);
        assert_eq!(status_number("active=1 starts=3 svc_tlvs=135", "starts"), Some(3));
        assert_eq!(status_number("active=1", "starts"), None);
    }

    #[test]
    fn a_new_session_gets_the_services_later() {
        let (start, s) = (Instant::now(), Duration::from_secs);
        let mut w = SessionWatch::new(s(20), Some(2), s(0));
        assert_eq!(w.look(Some(2), s(0), start), None);
        assert_eq!(w.look(Some(3), s(0), start), Some(Services::TakeOut));
        assert_eq!(w.look(Some(3), s(0), start + s(19)), None);
        // Another one in the meantime: the wait begins again, without a second word about it
        assert_eq!(w.look(Some(4), s(0), start + s(19)), None);
        assert_eq!(w.look(None, s(0), start + s(38)), None);
        assert_eq!(w.look(Some(4), s(0), start + s(39)), Some(Services::PutBack));
        assert_eq!(w.look(Some(4), s(0), start + s(60)), None);
        // A sleep counts too, whatever the driver says
        assert_eq!(w.look(None, s(300), start + s(61)), Some(Services::TakeOut));
        let mut never = SessionWatch::new(s(0), Some(1), s(0));
        assert_eq!(never.look(Some(2), s(9), start), None);
    }
}
