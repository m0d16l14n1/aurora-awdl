// SPDX-License-Identifier: GPL-2.0-only AND MIT
//! Apple devices nearby, on the local network and over AWDL. Other people's are among them: only asking one
//! tells whether it is the user's.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use indexmap::IndexMap;
use socket2::{Domain, Protocol, Socket, Type};

use super::bulk;
use crate::airplay::on_lan;
use crate::clip::lan::lan;
use crate::dns::{self, COMPANION_SERVICE, TYPE_A, TYPE_AAAA, TYPE_PTR, TYPE_SRV, unescape_label};
use crate::link::{Link, look, look_for};
use crate::sock;
use crate::util::Lock;

const GROUP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);
/// Everybody on the network can answer
const MAX_FOUND: usize = 64;
/// Each looks for this long; a device that sleeps takes a second
const LAN_TIME: Duration = Duration::from_secs(2);
const AWDL_TIME: Duration = Duration::from_secs(3);
const STREAM_TIME: Duration = Duration::from_secs(4);
/// Asking avahi starts a program
const AVAHI_EVERY: Duration = Duration::from_secs(300);
const AVAHI_TIME: Duration = Duration::from_secs(3);

/// One way to a device
#[derive(Clone, Debug, PartialEq)]
pub struct Endpoint {
    pub at: SocketAddr,
    /// Over AWDL, not on the local network
    pub awdl: bool,
    pub name: String,
    pub host: String,
}

impl Endpoint {
    /// The same for as long as the device keeps its name on that network. Over AWDL it has another one.
    pub fn key(&self) -> String {
        [&self.host, &self.name].into_iter().find(|n| !n.is_empty()).cloned().unwrap_or_else(|| self.at.ip().to_string())
    }
}

/// What finds them
pub trait Look: Send + Sync {
    fn devices(&self) -> Vec<Endpoint>;
    /// Where this device has opened the service of this name, see `bulk`
    fn stream(&self, name: &str, on: &Endpoint) -> Option<SocketAddr>;
}

pub struct Finder {
    awdl: Link,
    avahi: Mutex<Option<Instant>>,
}

impl Finder {
    pub fn new(awdl: &str) -> Finder {
        Finder { awdl: Link::new(awdl), avahi: Mutex::default() }
    }

    fn on_lan(&self) -> Vec<Endpoint> {
        let found = ask(COMPANION_SERVICE, LAN_TIME, &|_| false).unwrap_or_else(|e| {
            log::debug!("Asking on the local network: {e}");
            Vec::new()
        });
        if !found.is_empty() {
            return found.into_iter().filter_map(|f| {
                Some(Endpoint { at: (f.ip?, f.port).into(), awdl: false, name: f.name, host: f.host })
            }).collect();
        }
        let mut last = self.avahi.hold();
        if last.is_some_and(|at| at.elapsed() < AVAHI_EVERY) {
            return Vec::new();
        }
        *last = Some(Instant::now());
        on_lan(service_name(COMPANION_SERVICE), AVAHI_TIME).into_iter().filter(|t| t.ifname != self.awdl.name()).filter_map(|t| {
            let mut ways = t.addresses().ok()?;
            ways.sort_by_key(|at| !at.is_ipv4());
            Some(Endpoint { at: *ways.first()?, awdl: false, name: t.name, host: t.host.to_lowercase() })
        }).collect()
    }

    /// Nothing if it is off: it is not for us to turn it on.
    fn on_awdl(&self) -> Vec<Endpoint> {
        let Some(on) = self.awdl.find().filter(|_| self.awdl.state().up) else { return Vec::new() };
        let found = look(&on, &[COMPANION_SERVICE], AWDL_TIME).inspect_err(|e| log::debug!("Asking over AWDL: {e}")).unwrap_or_default();
        found.into_iter().take(MAX_FOUND).filter_map(|s| {
            Some(Endpoint { at: SocketAddrV6::new(s.ipv6?, s.port, 0, on.index).into(), awdl: true, name: s.instance, host: s.host_name.to_lowercase() })
        }).collect()
    }
}

impl Look for Finder {
    fn devices(&self) -> Vec<Endpoint> {
        thread::scope(|s| {
            let near = s.spawn(|| self.on_awdl());
            let mut found = self.on_lan();
            found.extend(near.join().unwrap_or_default());
            found
        })
    }

    fn stream(&self, name: &str, on: &Endpoint) -> Option<SocketAddr> {
        let same = |found: &str| found.to_lowercase() == name.to_lowercase();
        let port = if on.awdl {
            let link = self.awdl.find()?;
            let found = look_for(&link, &[bulk::SERVICE], STREAM_TIME, &|s| same(&s.instance)).ok()?;
            found.iter().find(|s| same(&s.instance))?.port
        } else {
            let found = ask(bulk::SERVICE, LAN_TIME, &|f| same(&f.name)).unwrap_or_default();
            found.iter().find(|f| same(&f.name)).map(|f| f.port)
                .or_else(|| on_lan(service_name(bulk::SERVICE), AVAHI_TIME).iter().find(|t| same(&t.name)).map(|t| t.port))?
        };
        // It is the device that told of it, so we know the way
        let mut at = on.at;
        at.set_port(port);
        Some(at)
    }
}

/// As avahi wants it
fn service_name(service: &str) -> &str {
    service.trim_end_matches(".local.")
}

// --------------------------------------------------------------------------------------- the local network

#[derive(Clone, Debug, PartialEq)]
struct Found {
    name: String,
    host: String,
    port: u16,
    /// None if it did not say, or only one that would need the interface
    ip: Option<IpAddr>,
}

/// What was heard of a service so far
struct Heard {
    service: String,
    /// The instances: in lower case, and as they were written
    names: IndexMap<String, String>,
    srvs: HashMap<String, (String, u16)>,
    v4: HashMap<String, Ipv4Addr>,
    v6: HashMap<String, Ipv6Addr>,
}

impl Heard {
    fn new(service: &str) -> Heard {
        Heard { service: service.into(), names: IndexMap::new(), srvs: HashMap::new(), v4: HashMap::new(), v6: HashMap::new() }
    }

    fn hear(&mut self, packet: &[u8]) {
        let Some(p) = dns::parse(packet).filter(|p| p.is_response) else { return };
        let of_it = format!(".{}", self.service);
        for (name, _) in p.ptrs.get(&self.service).into_iter().flatten().filter(|(name, ttl)| *ttl > 0 && name.ends_with(&of_it)) {
            if self.names.len() < MAX_FOUND {
                self.names.entry(name.clone()).or_insert_with(|| p.spelling.get(name).unwrap_or(name).clone());
            }
        }
        let room = |have: usize| have < 4 * MAX_FOUND;
        for (name, (host, port, ttl)) in &p.srvs {
            if *ttl > 0 && *port > 0 && name.ends_with(&of_it) && room(self.srvs.len()) {
                self.srvs.insert(name.clone(), (host.clone(), *port));
            }
        }
        for (host, (ip, ttl)) in &p.a_records {
            if *ttl > 0 && room(self.v4.len()) {
                self.v4.insert(host.clone(), *ip);
            }
        }
        for (host, (ip, ttl)) in &p.aaaas {
            if *ttl > 0 && !ip.is_unicast_link_local() && room(self.v6.len()) {
                self.v6.insert(host.clone(), *ip);
            }
        }
    }

    fn found(&self) -> Vec<Found> {
        self.names.iter().filter_map(|(key, spelled)| {
            let (host, port) = self.srvs.get(key)?;
            let label = spelled.get(..spelled.len().checked_sub(self.service.len() + 1)?)?;
            let ip = self.v4.get(host).map(|ip| (*ip).into()).or_else(|| self.v6.get(host).map(|ip| (*ip).into()));
            Some(Found { name: unescape_label(label), host: host.clone(), port: *port, ip })
        }).collect()
    }

    /// What it did not say by itself
    fn missing(&self) -> Vec<(String, u16)> {
        self.names.keys().flat_map(|name| match self.srvs.get(name) {
            None => vec![(name.clone(), TYPE_SRV)],
            Some((host, _)) if !self.v4.contains_key(host) && !self.v6.contains_key(host) => vec![(host.clone(), TYPE_A), (host.clone(), TYPE_AAAA)],
            Some(_) => Vec::new(),
        }).collect()
    }
}

/// Ask on the local network, over IPv4: there Apple devices do not answer the same question over IPv6. It ends
/// early once the wanted one is found.
fn ask(service: &str, time: Duration, wanted: &dyn Fn(&Found) -> bool) -> crate::Result<Vec<Found>> {
    match lan().and_then(|lan| lan.ipv4) {
        Some(ours) => ask_with(&open(ours)?, GROUP, service, time, wanted),
        None => Ok(Vec::new()),
    }
}

fn open(ours: Ipv4Addr) -> io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    let _ = s.set_reuse_port(true); // avahi and systemd-resolved have the port as well
    let any = |port| SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into();
    if s.bind(&any(GROUP.port())).is_ok() {
        s.join_multicast_v4(GROUP.ip(), &ours)?;
    } else {
        s.bind(&any(0))?; // who is asked from another port answers to it
    }
    s.set_multicast_if_v4(&ours)?;
    s.set_multicast_ttl_v4(255)?;
    s.set_multicast_loop_v4(false)?;
    Ok(s.into())
}

fn ask_with(sock: &UdpSocket, to: SocketAddrV4, service: &str, time: Duration, wanted: &dyn Fn(&Found) -> bool) -> crate::Result<Vec<Found>> {
    const AGAIN: Duration = Duration::from_millis(900);
    sock.set_nonblocking(true)?;
    let question = dns::query(service, TYPE_PTR)?;
    let mut heard = Heard::new(service);
    let mut asked = HashSet::new();
    let (start, mut rounds) = (Instant::now(), 0);
    let mut packet = [0; 9000];
    loop {
        if start.elapsed() >= AGAIN * rounds {
            match sock.send_to(&question, to) {
                Err(e) if rounds == 0 => return Err(e.into()),
                _ => asked.clear(), // the network may be gone by now: what was heard counts
            }
            rounds += 1;
        }
        for (name, kind) in heard.missing() {
            if asked.insert((name.clone(), kind)) && let Ok(question) = dns::query(&name, kind) {
                let _ = sock.send_to(&question, to);
            }
        }
        let found = heard.found();
        let left = time.saturating_sub(start.elapsed());
        if left.is_zero() || found.iter().any(wanted) {
            return Ok(found);
        }
        sock::readable(sock, Some(left.min((AGAIN * rounds).saturating_sub(start.elapsed()))), &|| false)?;
        // No more than some at once: on a busy network this would never end
        for _ in 0..64 {
            match sock.recv_from(&mut packet) {
                Ok((n, _)) => heard.hear(&packet[..n]),
                Err(_) => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{Service, Txt, encode_name};

    fn announce(name: &str, host: &str, ipv4: Option<Ipv4Addr>) -> Vec<u8> {
        Service { service_type: COMPANION_SERVICE.into(), instance: name.into(), host: host.into(), ipv6: "fe80::1".parse().unwrap(), ipv4,
                  port: 49152, txt: Txt::new(), quic: None }.announcement(120).unwrap()
    }

    /// An answer with only this record in it
    fn record(name: &str, kind: u16, data: &[u8]) -> Vec<u8> {
        [&[0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0][..], &encode_name(name).unwrap(), &kind.to_be_bytes(), &[0, 1, 0, 0, 0, 120],
         &(data.len() as u16).to_be_bytes(), data].concat()
    }

    /// A network with one device that says no more than it is asked for
    #[test]
    fn asking_for_all_of_it() {
        let (device, me) = (UdpSocket::bind("127.0.0.1:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
        let SocketAddr::V4(to) = device.local_addr().unwrap() else { unreachable!() };
        device.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let t = thread::spawn(move || {
            let name = "Ann\\.s Mac._companion-link._tcp.local.";
            let mut buf = [0; 1500];
            let mut kinds = Vec::new();
            while kinds.len() < 5 {
                let (n, from) = device.recv_from(&mut buf).unwrap();
                let (asked, kind, _) = dns::parse(&buf[..n]).unwrap().questions.remove(0);
                kinds.push(kind);
                let answer = match kind {
                    TYPE_PTR if kinds.len() == 1 => continue, // it did not hear that one
                    TYPE_PTR => record(COMPANION_SERVICE, TYPE_PTR, &encode_name(name).unwrap()),
                    TYPE_SRV => record(&asked, TYPE_SRV, &[&[0, 0, 0, 0, 0xc0, 0][..], &encode_name("Anns-Mac.local.").unwrap()].concat()),
                    TYPE_A => record(&asked, TYPE_A, &[192, 0, 2, 7]),
                    _ => record(&asked, TYPE_AAAA, &"fe80::7".parse::<Ipv6Addr>().unwrap().octets()),
                };
                device.send_to(&answer, from).unwrap();
            }
            kinds
        });
        let found = ask_with(&me, to, COMPANION_SERVICE, Duration::from_secs(5), &|f| f.ip.is_some()).unwrap();
        assert_eq!(found, [Found { name: "Ann.s Mac".into(), host: "anns-mac.local.".into(), port: 49152, ip: Some([192, 0, 2, 7].into()) }]);
        // The last question may still be on its way when we are done
        assert_eq!(t.join().unwrap(), [TYPE_PTR, TYPE_PTR, TYPE_SRV, TYPE_A, TYPE_AAAA]);
    }

    /// The network goes away after the first answer
    #[cfg(target_os = "linux")]
    #[test]
    fn what_was_found_stays() {
        let (device, me) = (UdpSocket::bind("0.0.0.0:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
        me.set_broadcast(true).unwrap();
        device.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (to, off) = (SocketAddrV4::new(Ipv4Addr::new(127, 255, 255, 255), device.local_addr().unwrap().port()), me.try_clone().unwrap());
        let t = thread::spawn(move || {
            let from = device.recv_from(&mut [0; 1500]).unwrap().1;
            off.set_broadcast(false).unwrap(); // nothing more goes out to that address
            device.send_to(&announce("Mac", "mac.local.", Some([192, 0, 2, 1].into())), from).unwrap();
        });
        let found = ask_with(&me, to, COMPANION_SERVICE, Duration::from_millis(1200), &|_| false).unwrap();
        assert_eq!(found.len(), 1);
        t.join().unwrap();
        assert!(ask_with(&me, to, COMPANION_SERVICE, Duration::from_millis(1200), &|_| false).is_err());
    }

    #[test]
    fn what_counts() {
        let mut heard = Heard::new(COMPANION_SERVICE);
        heard.hear(&announce("Mac", "mac.local.", Some([192, 0, 2, 1].into())));
        heard.hear(&announce("Phone", "phone.local.", None)); // only an address that needs the interface
        heard.hear(b"nonsense");
        let query = dns::query(COMPANION_SERVICE, TYPE_PTR).unwrap();
        heard.hear(&query);
        let found = heard.found();
        assert_eq!(found.iter().map(|f| (f.name.as_str(), f.ip)).collect::<Vec<_>>(), [("Mac", Some([192, 0, 2, 1].into())), ("Phone", None)]);
        assert_eq!(heard.missing(), [("phone.local.".into(), TYPE_A), ("phone.local.".into(), TYPE_AAAA)]);
        // Somebody announces any number of them
        for n in 0..1000 {
            heard.hear(&announce(&format!("x{n}"), &format!("x{n}.local."), Some([192, 0, 2, 2].into())));
        }
        assert!(heard.names.len() <= MAX_FOUND && heard.srvs.len() <= 4 * MAX_FOUND && heard.v4.len() <= 4 * MAX_FOUND);
        assert_eq!(heard.found()[0], found[0]);
    }

    #[test]
    fn one_key_for_a_device() {
        let end = |name: &str, host: &str| Endpoint { at: "192.0.2.1:5".parse().unwrap(), awdl: false, name: name.into(), host: host.into() };
        assert_eq!([end("n", "h").key(), end("n", "").key(), end("", "").key()], ["h", "n", "192.0.2.1"]);
    }
}
