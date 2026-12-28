// SPDX-License-Identifier: GPL-2.0-only
//! Multicast DNS on one interface (ff02::fb, port 5353): announces our services, answers questions about
//! them, and remembers what others announce.
//!
//! `Core` decides and has no socket and no clock of its own; `Mdns` gives it both.

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use log::debug;
use socket2::{Domain, Protocol, SockRef, Socket, Type};

use crate::dns::{self, ASQUIC_SERVICE, Packet, SHARE_SERVICE, Service, Txt};
use crate::error::Result;
use crate::util::Lock;

const GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
const PORT: u16 = 5353;
const TTL: u32 = 120;
/// Records kept per kind: anyone on the link can announce as many as they like
const MAX_RECORDS: usize = 512;
const MAX_TTL: u32 = 4500;
/// Two multicast answers are at least this far apart. A room full of devices asks every second each, and
/// multicast is the slowest thing the radio sends: it takes the air from a running transfer.
const ANSWER_INTERVAL: Duration = Duration::from_millis(250);

/// A device that shares files
#[derive(Clone, Debug, PartialEq)]
pub struct SharePeer {
    pub instance_id: String,
    pub service_name: String,
    pub host_name: String,
    pub ipv6: Ipv6Addr,
    pub port: u16,
    pub flags: u32,
    pub ifname: String,
    pub last_seen: Instant,
}

/// Any other service somebody announced
#[derive(Clone, Debug, PartialEq)]
pub struct ServiceRecord {
    pub service_type: String,
    /// Its name as people wrote it
    pub instance: String,
    pub full_name: String,
    pub host_name: String,
    pub port: u16,
    pub ipv6: Option<Ipv6Addr>,
    pub ipv4: Option<Ipv4Addr>,
    pub txt: Txt,
    pub ifname: String,
    pub last_seen: Instant,
}

/// Who wants to know. Called from the receiving thread, with nothing locked.
pub trait Listener: Send + Sync {
    fn peer(&self, _peer: &SharePeer) {}
    fn peer_gone(&self, _instance_id: &str) {}
    fn service(&self, _service: &ServiceRecord) {}
    /// A sender on the link we had not heard before; its first packet is an mDNS one
    fn source(&self, _ip: Ipv6Addr) {}
    /// This one asks who takes files, and knows some already. Are we among them?
    fn asked(&self, _ip: Ipv6Addr, _knows_us: bool) {}
}

impl Listener for () {}

// ---------------------------------------------------------------- what we know of others

struct Kept<T> {
    value: T,
    until: Instant,
}

type Store<T> = HashMap<String, Kept<T>>;

struct Srv {
    host: String,
    port: u16,
    /// The name of the service as its sender wrote it
    spelling: String,
}

#[derive(Default)]
struct Cache {
    hosts: Store<Ipv6Addr>,
    hosts4: Store<Ipv4Addr>,
    srvs: Store<Srv>,
    txts: Store<Txt>,
    peers: HashMap<String, SharePeer>,
    services: HashMap<String, ServiceRecord>,
    /// When the first record runs out
    next: Option<Instant>,
}

/// Until its ttl runs out; a ttl of 0 is a goodbye.
fn keep<T>(store: &mut Store<T>, next: &mut Option<Instant>, name: &str, value: T, ttl: u32, now: Instant) {
    if ttl == 0 {
        store.remove(name);
    } else if store.len() < MAX_RECORDS || store.contains_key(name) {
        let until = now + Duration::from_secs(ttl.min(MAX_TTL).into());
        *next = Some(next.map_or(until, |n| n.min(until)));
        store.insert(name.to_string(), Kept { value, until });
    }
}

fn instance_of<'a>(name: &'a str, service: &str) -> Option<&'a str> {
    name.strip_suffix(service)?.strip_suffix('.')
}

impl Cache {
    /// Drops a service. If it was a device that shares files, that is told.
    fn forget(&mut self, name: &str, gone: &mut Vec<String>) {
        self.srvs.remove(name);
        self.txts.remove(name);
        self.services.remove(name);
        let id = instance_of(name, SHARE_SERVICE).unwrap_or(name);
        if self.peers.remove(id).is_some() {
            gone.push(id.to_string());
        }
    }

    /// Forgets the records that ran out, and the devices and services that stood on them.
    fn sweep(&mut self, now: Instant, gone: &mut Vec<String>) {
        if self.next.is_none_or(|next| now < next) {
            return;
        }
        let ended: Vec<String> = self.srvs.iter().filter(|(_, k)| k.until <= now).map(|(n, _)| n.clone()).collect();
        for name in ended {
            self.forget(&name, gone);
        }
        self.hosts.retain(|_, k| k.until > now);
        self.hosts4.retain(|_, k| k.until > now);
        self.txts.retain(|_, k| k.until > now);
        self.next = (self.hosts.values().map(|k| k.until)).chain(self.hosts4.values().map(|k| k.until))
            .chain(self.srvs.values().map(|k| k.until)).chain(self.txts.values().map(|k| k.until)).min();
    }

    /// The services this packet speaks for: the ones it names, and those of the hosts it names or comes
    /// from. The cache holds others too; that says nothing about whether they are still there.
    fn heard_in(&self, p: &Packet, from: Ipv6Addr) -> HashSet<String> {
        let mut names: HashSet<String> = p.ptrs.values().flatten().filter(|t| t.1 > 0).map(|t| t.0.clone()).collect();
        names.extend(p.srvs.iter().filter(|(_, s)| s.2 > 0).map(|(n, _)| n.clone()));
        names.extend(p.txts.iter().filter(|(_, t)| t.1 > 0).map(|(n, _)| n.clone()));
        let mut hosts: HashSet<&str> = p.aaaas.iter().filter(|(_, a)| a.1 > 0).map(|(h, _)| h.as_str()).collect();
        hosts.extend(p.a_records.iter().filter(|(_, a)| a.1 > 0).map(|(h, _)| h.as_str()));
        hosts.extend(self.hosts.iter().filter(|(_, k)| k.value == from).map(|(h, _)| h.as_str()));
        names.extend(self.srvs.iter().filter(|(_, k)| hosts.contains(k.value.host.as_str())).map(|(n, _)| n.clone()));
        names
    }

    fn ipv6(&self, p: &Packet, host: &str) -> Option<Ipv6Addr> {
        let new = p.aaaas.get(host).filter(|a| a.1 > 0).map(|a| a.0);
        new.or_else(|| self.hosts.get(host).map(|k| k.value))
    }

    fn ipv4(&self, p: &Packet, host: &str) -> Option<Ipv4Addr> {
        let new = p.a_records.get(host).filter(|a| a.1 > 0).map(|a| a.0);
        new.or_else(|| self.hosts4.get(host).map(|k| k.value))
    }

    fn txt(&self, p: &Packet, name: &str) -> Txt {
        let new = p.txts.get(name).filter(|t| t.1 > 0).map(|t| &t.0);
        new.or_else(|| self.txts.get(name).map(|k| &k.value)).cloned().unwrap_or_default()
    }
}

// ---------------------------------------------------------------- what to do about a packet

/// What has to happen after a packet or after some time, in this order
#[derive(Default)]
pub struct Todo {
    pub source: Option<Ipv6Addr>,
    /// Who asks for those that take files, and whether it knows us
    pub asked: Option<(Ipv6Addr, bool)>,
    /// Packets, to everyone or to one
    pub send: Vec<(Vec<u8>, Option<SocketAddrV6>)>,
    pub gone: Vec<String>,
    pub peers: Vec<SharePeer>,
    pub services: Vec<ServiceRecord>,
}

pub struct Core {
    ifname: String,
    browse: Vec<String>,
    reannounce: Duration,
    ours: Vec<Service>,
    announced: Option<Instant>,
    cache: Cache,
    sources: HashSet<Ipv6Addr>,
}

pub(crate) fn number(text: &str) -> u32 {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(digits) => u32::from_str_radix(digits, 16),
        None => text.parse(),
    }.unwrap_or(0)
}

impl Core {
    /// `browse`: the services to look for besides the ones that share files
    pub fn new(ifname: &str, browse: &[&str], reannounce: Duration) -> Self {
        Core {
            ifname: ifname.into(), browse: browse.iter().map(|s| dns::service_type(s)).collect(), reannounce,
            ours: Vec::new(), announced: None, cache: Cache::default(), sources: HashSet::new(),
        }
    }

    /// Announce this from now on, in place of the one with the same name if there is one. The packet that
    /// does it, or an error if it has a name that cannot be sent.
    pub fn publish(&mut self, service: Service) -> Result<Vec<u8>> {
        let packet = service.announcement(TTL)?;
        let name = service.full_name().to_lowercase();
        self.ours.retain(|s| s.full_name().to_lowercase() != name);
        self.ours.push(service);
        Ok(packet)
    }

    /// Our services of this type are gone; the packets that say goodbye.
    pub fn withdraw(&mut self, service_type: &str) -> Vec<Vec<u8>> {
        let gone = self.ours.extract_if(.., |s| s.service_type == service_type);
        gone.filter_map(|s| s.announcement(0).ok()).collect()
    }

    fn announcements(&self, ttl: u32) -> Vec<Vec<u8>> {
        self.ours.iter().filter_map(|s| s.announcement(ttl).ok()).collect()
    }

    /// Everything we announce, to all and, before that, to the one who asked
    fn announce(&mut self, to: Option<SocketAddrV6>, now: Instant) -> Vec<(Vec<u8>, Option<SocketAddrV6>)> {
        self.announced = Some(now);
        let mut out = Vec::new();
        for packet in self.announcements(TTL) {
            if to.is_some() {
                out.push((packet.clone(), to));
            }
            out.push((packet, None));
        }
        out
    }

    fn due(&self) -> Option<Instant> {
        if self.ours.is_empty() || self.reannounce.is_zero() {
            return None;
        }
        self.announced.map(|t| t + self.reannounce)
    }

    /// When `tick` has something to do next
    pub fn next(&self) -> Option<Instant> {
        self.due().into_iter().chain(self.cache.next).min()
    }

    pub fn tick(&mut self, now: Instant) -> Todo {
        let mut todo = Todo::default();
        if !self.ours.is_empty() && !self.reannounce.is_zero() && self.due().is_none_or(|due| due <= now) {
            todo.send = self.announce(None, now);
        }
        self.cache.sweep(now, &mut todo.gone);
        todo
    }

    /// Answer a question about something of ours: to everyone, unless we have just done so.
    fn answer(&mut self, p: &Packet, from: SocketAddrV6, now: Instant) -> Vec<(Vec<u8>, Option<SocketAddrV6>)> {
        if p.questions.is_empty() || self.ours.is_empty() {
            return Vec::new();
        }
        let mut names = HashSet::new();
        for s in &self.ours {
            names.extend([s.service_type.to_lowercase(), s.full_name().to_lowercase(), s.host.to_lowercase()]);
            if let Some((instance, _)) = &s.quic {
                names.extend([ASQUIC_SERVICE.to_string(), format!("{instance}.{ASQUIC_SERVICE}").to_lowercase()]);
            }
        }
        // A and NSEC too: the answer carries the NSEC that says there is no A record
        let types = [dns::TYPE_PTR, dns::TYPE_SRV, dns::TYPE_TXT, dns::TYPE_AAAA, dns::TYPE_A, dns::TYPE_NSEC, dns::TYPE_ANY];
        let asked = p.questions.iter().filter(|(name, kind, _)| names.contains(name) && types.contains(kind));
        let (mut ours, mut alone) = (false, false);
        for (_, _, unicast) in asked {
            ours = true;
            alone |= unicast;
        }
        let to = alone.then_some(from);
        if !ours {
            Vec::new()
        } else if self.announced.is_none_or(|t| now.duration_since(t) >= ANSWER_INTERVAL) {
            self.announce(to, now)
        } else if to.is_some() {
            self.announcements(TTL).into_iter().map(|packet| (packet, to)).collect()
        } else {
            Vec::new()
        }
    }

    /// Nothing if this is no question for devices that take files, or it does not say that its sender knows any
    fn knows_us(&self, p: &Packet, from: Ipv6Addr) -> Option<bool> {
        let asks = p.questions.iter().any(|(name, kind, _)| name == SHARE_SERVICE && *kind == dns::TYPE_PTR);
        if p.is_response || p.more || !asks {
            return None;
        }
        let us = self.ours.iter().find(|s| s.service_type == SHARE_SERVICE)?.full_name().to_lowercase();
        let known = p.ptrs.get(SHARE_SERVICE)?;
        let itself = |name: &str| {
            let host = self.cache.srvs.get(name).and_then(|k| self.cache.hosts.get(&k.value.host));
            host.is_some_and(|k| k.value == from)
        };
        let knows_us = known.iter().any(|(name, _)| *name == us);
        (knows_us || known.iter().any(|(name, _)| !itself(name))).then_some(knows_us)
    }

    pub fn packet(&mut self, data: &[u8], from: SocketAddrV6, now: Instant) -> Todo {
        let mut todo = Todo::default();
        let ip = *from.ip();
        if ip.is_unicast_link_local() && !self.sources.contains(&ip) {
            if self.sources.len() >= MAX_RECORDS {
                self.sources.clear();
            }
            self.sources.insert(ip);
            todo.source = Some(ip);
        }
        let Some(p) = dns::parse(data) else { return todo };
        todo.send = self.answer(&p, from, now);
        // With a question come the answers its sender knows already. They tell what it once heard of others, for
        // up to 75 minutes after those have left: only that the sender itself is there is news.
        todo.asked = self.knows_us(&p, ip).map(|us| (ip, us));
        let p = if p.is_response { p } else { Packet::default() };

        let c = &mut self.cache;
        for (host, (ip, ttl)) in &p.aaaas {
            keep(&mut c.hosts, &mut c.next, host, *ip, *ttl, now);
        }
        for (host, (ip, ttl)) in &p.a_records {
            keep(&mut c.hosts4, &mut c.next, host, *ip, *ttl, now);
        }
        let mut ask: Vec<(&str, u16)> = Vec::new();
        for (name, (host, port, ttl)) in &p.srvs {
            if *ttl == 0 {
                c.forget(name, &mut todo.gone);
            } else if *port > 0 {
                let srv = Srv { host: host.clone(), port: *port, spelling: p.spelling.get(name).unwrap_or(name).clone() };
                keep(&mut c.srvs, &mut c.next, name, srv, *ttl, now);
                if !c.hosts.contains_key(host) && !c.hosts4.contains_key(host) {
                    ask.push((host, dns::TYPE_AAAA));
                }
            }
        }
        for (name, (txt, ttl)) in &p.txts {
            keep(&mut c.txts, &mut c.next, name, txt.clone(), *ttl, now);
        }
        for service in [SHARE_SERVICE, ASQUIC_SERVICE].into_iter().chain(self.browse.iter().map(String::as_str)) {
            for (target, ttl) in p.ptrs.get(service).into_iter().flatten() {
                if *ttl == 0 {
                    c.forget(target, &mut todo.gone);
                } else if !c.srvs.contains_key(target) {
                    ask.extend([(target.as_str(), dns::TYPE_SRV), (target, dns::TYPE_TXT)]);
                }
            }
        }
        // A name can be one that we could read but not write back
        todo.send.extend(ask.iter().take(16).filter_map(|(name, kind)| Some((dns::query(name, *kind).ok()?, None))));

        for name in c.heard_in(&p, ip) {
            let Some(Kept { value: srv, .. }) = c.srvs.get(&name) else { continue };
            let (host, port) = (srv.host.clone(), srv.port);
            let (ipv6, ipv4) = (c.ipv6(&p, &host), c.ipv4(&p, &host));
            if let Some(id) = instance_of(&name, SHARE_SERVICE) {
                let ours = self.ours.iter().any(|s| s.full_name().to_lowercase() == name);
                if let Some(ipv6) = ipv6 && !ours {
                    let flags = c.txt(&p, &name).get("flags").map_or(0, |f| number(f));
                    let peer = SharePeer { instance_id: id.into(), service_name: name.clone(), host_name: host.clone(),
                                           ipv6, port, flags, ifname: self.ifname.clone(), last_seen: now };
                    c.peers.insert(id.into(), peer.clone());
                    todo.peers.push(peer);
                }
            }
            for service in &self.browse {
                if instance_of(&name, service).is_none() || (ipv6.is_none() && ipv4.is_none()) {
                    continue;
                }
                let written = p.spelling.get(&name).unwrap_or(&srv.spelling);
                let label = written.get(..written.len().saturating_sub(service.len() + 1)).unwrap_or(written);
                let record = ServiceRecord {
                    service_type: service.clone(), instance: dns::unescape_label(label), full_name: name.clone(),
                    host_name: host.clone(), port, ipv6, ipv4, txt: c.txt(&p, &name), ifname: self.ifname.clone(),
                    last_seen: now,
                };
                c.services.insert(name.clone(), record.clone());
                todo.services.push(record);
            }
        }
        todo
    }
}

// ---------------------------------------------------------------- the socket

struct Inner {
    ifname: String,
    ifindex: u32,
    socket: UdpSocket,
    core: Mutex<Core>,
    listener: Arc<dyn Listener>,
    stopped: Mutex<bool>,
    stopping: Condvar,
}

/// The announcer and listener on one interface, until it is dropped
pub struct Mdns {
    inner: Arc<Inner>,
    thread: Option<JoinHandle<()>>,
}

fn open(ifindex: u32) -> Result<UdpSocket> {
    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    #[cfg(unix)]
    let _ = s.set_reuse_port(true); // avahi and systemd-resolved have the port as well
    s.set_only_v6(true)?;
    #[cfg(target_os = "linux")]
    {
        // Only what comes in on the interface we join on, not what others here joined elsewhere
        const IPV6_MULTICAST_ALL: libc::c_int = 29;
        use std::os::fd::AsRawFd;
        let off: libc::c_int = 0;
        // SAFETY: the pointer and the size describe `off`
        unsafe {
            libc::setsockopt(s.as_raw_fd(), libc::IPPROTO_IPV6, IPV6_MULTICAST_ALL, (&raw const off).cast(),
                             size_of_val(&off) as libc::socklen_t);
        }
    }
    s.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, PORT, 0, 0).into())?;
    s.join_multicast_v6(&GROUP, ifindex)?;
    s.set_multicast_if_v6(ifindex)?;
    s.set_multicast_hops_v6(255)?;
    s.set_multicast_loop_v6(false)?;
    Ok(s.into())
}

impl Inner {
    fn send(&self, packets: Vec<(Vec<u8>, Option<SocketAddrV6>)>) {
        let everyone = SocketAddrV6::new(GROUP, PORT, 0, self.ifindex);
        for (packet, to) in packets {
            let to = to.map_or(everyone, |to| SocketAddrV6::new(*to.ip(), to.port(), 0, self.ifindex));
            if let Err(e) = self.socket.send_to(&packet, to) {
                debug!("mDNS send on {}: {e}", self.ifname);
            }
        }
    }

    fn act(&self, todo: Todo) {
        if let Some(ip) = todo.source {
            self.listener.source(ip);
        }
        if let Some((ip, knows_us)) = todo.asked {
            self.listener.asked(ip, knows_us);
        }
        self.send(todo.send);
        todo.gone.iter().for_each(|id| self.listener.peer_gone(id));
        todo.peers.iter().for_each(|peer| self.listener.peer(peer));
        todo.services.iter().for_each(|service| self.listener.service(service));
    }

    /// True if we were stopped in the meantime
    fn pause(&self, time: Duration) -> bool {
        let stopped = self.stopped.hold();
        *self.stopping.wait_timeout_while(stopped, time, |stopped| !*stopped)
            .unwrap_or_else(std::sync::PoisonError::into_inner).0
    }

    fn run(&self) {
        // On Linux stopping wakes us up; elsewhere it may have to wait for this
        let longest = Duration::from_secs(if cfg!(target_os = "linux") { 30 } else { 1 });
        let mut buf = vec![0; 9000];
        let mut timeout = Duration::ZERO;
        while !*self.stopped.hold() {
            let now = Instant::now();
            let (todo, next) = {
                let mut core = self.core.hold();
                (core.tick(now), core.next())
            };
            self.act(todo);
            let wait = next.map_or(longest, |t| t.saturating_duration_since(now)).clamp(Duration::from_millis(1), longest);
            if wait != timeout && self.socket.set_read_timeout(Some(wait)).is_ok() {
                timeout = wait;
            }
            match self.socket.recv_from(&mut buf) {
                Ok((n, SocketAddr::V6(from))) if from.scope_id() == 0 || from.scope_id() == self.ifindex => {
                    let todo = self.core.hold().packet(&buf[..n], from, Instant::now());
                    self.act(todo);
                }
                Ok(_) => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
                Err(_) if *self.stopped.hold() => {}
                Err(e) => {
                    // The interface went down (a sleep, a driver restart) or the like: it may come back
                    debug!("mDNS receive on {}: {e}", self.ifname);
                    self.pause(Duration::from_secs(1));
                }
            }
        }
    }
}

impl Mdns {
    /// On the interface with this index
    pub fn start(core: Core, ifindex: u32, listener: Arc<dyn Listener>) -> Result<Self> {
        let inner = Arc::new(Inner {
            ifname: core.ifname.clone(), ifindex, socket: open(ifindex)?, core: Mutex::new(core), listener,
            stopped: Mutex::new(false), stopping: Condvar::new(),
        });
        let running = inner.clone();
        let thread = std::thread::Builder::new().name(format!("mdns-{}", inner.ifname)).spawn(move || running.run())?;
        let mdns = Mdns { inner, thread: Some(thread) };
        mdns.burst(2, Duration::from_millis(200));
        Ok(mdns)
    }

    pub fn publish(&self, service: Service) -> Result<()> {
        let packet = self.inner.core.hold().publish(service)?;
        self.inner.send(vec![(packet, None)]);
        Ok(())
    }

    /// Take our services of this type back: others drop them from their lists now.
    pub fn withdraw(&self, service_type: &str) {
        let packets = self.inner.core.hold().withdraw(service_type);
        self.inner.send(packets.into_iter().map(|p| (p, None)).collect());
    }

    pub fn announce(&self) {
        let packets = self.inner.core.hold().announce(None, Instant::now());
        self.inner.send(packets);
    }

    /// Announce now and a few times more, for one who is just waking up.
    pub fn burst(&self, count: u32, interval: Duration) {
        self.announce();
        let inner = self.inner.clone();
        if count > 1 && !inner.core.hold().ours.is_empty() {
            let more = std::thread::Builder::new().name("awdl-burst".into()).spawn(move || {
                for _ in 1..count {
                    if inner.pause(interval) {
                        return;
                    }
                    let packets = inner.core.hold().announce(None, Instant::now());
                    inner.send(packets);
                }
            });
            if let Err(e) = more {
                log::warn!("mDNS: said once, not {count} times: {e}");
            }
        }
    }

    /// Ask who has services of this type.
    pub fn ask(&self, service_type: &str) {
        if let Ok(packet) = dns::query(service_type, dns::TYPE_PTR) {
            self.inner.send(vec![(packet, None)]);
        }
    }

    pub fn peers(&self) -> Vec<SharePeer> {
        self.inner.core.hold().cache.peers.values().cloned().collect()
    }

    pub fn services(&self, service_type: &str) -> Vec<ServiceRecord> {
        let core = self.inner.core.hold();
        core.cache.services.values().filter(|s| s.service_type == service_type).cloned().collect()
    }

    /// Instance and port of the HTTP/3 receivers this host announces
    pub fn quic_of(&self, host: &str) -> Vec<(String, u16)> {
        let host = host.trim_end_matches('.').to_lowercase();
        self.inner.core.hold().cache.srvs.iter()
            .filter(|(_, k)| k.value.host.trim_end_matches('.') == host)
            .filter_map(|(name, k)| Some((instance_of(name, ASQUIC_SERVICE)?.to_string(), k.value.port)))
            .collect()
    }
}

impl Drop for Mdns {
    fn drop(&mut self) {
        let goodbye = self.inner.core.hold().announcements(0);
        self.inner.send(goodbye.into_iter().map(|p| (p, None)).collect());
        *self.inner.stopped.hold() = true;
        self.inner.stopping.notify_all();
        // "Not connected", but it wakes up the one that is receiving
        let _ = SockRef::from(&self.inner.socket).shutdown(std::net::Shutdown::Both);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from(ip: &str) -> SocketAddrV6 {
        SocketAddrV6::new(ip.parse().unwrap(), PORT, 0, 2)
    }

    fn device(instance: &str, ip: &str) -> Service {
        Service {
            service_type: SHARE_SERVICE.into(), instance: instance.into(), host: format!("{instance}.local."), ipv6: ip.parse().unwrap(),
            ipv4: None, port: 8770, txt: Txt::from([("flags".into(), "1".into())]), quic: None,
        }
    }

    /// Who takes files? With the ones that are known already, as a phone asks.
    fn question(known: &[&str]) -> Vec<u8> {
        let record = |packet: Vec<u8>| packet[12..].to_vec();
        let mut out = dns::query(SHARE_SERVICE, dns::TYPE_PTR).unwrap();
        out[7] = known.len() as u8;
        for instance in known {
            let pointer = record(dns::query(&format!("{instance}.{SHARE_SERVICE}"), 0).unwrap());
            let name = &pointer[..pointer.len() - 4];
            out.extend(record(dns::query(SHARE_SERVICE, dns::TYPE_PTR).unwrap()));
            out.extend(4000u32.to_be_bytes());
            out.extend((name.len() as u16).to_be_bytes());
            out.extend(name);
        }
        out
    }

    #[test]
    fn does_the_one_who_asks_know_us() {
        let now = Instant::now();
        let mut core = Core::new("lo", &[], Duration::ZERO);
        let asked = |core: &mut Core, packet: &[u8]| core.packet(packet, from("fe80::b"), now).asked.map(|(_, us)| us);
        assert_eq!(asked(&mut core, &question(&["other"])), None); // we do not say that we take files
        core.publish(device("Us", "fe80::1")).unwrap();
        assert_eq!(asked(&mut core, &question(&["other"])), Some(false));
        assert_eq!(asked(&mut core, &question(&["other", "us"])), Some(true));
        assert_eq!(asked(&mut core, &question(&["us"])), Some(true));
        assert_eq!(asked(&mut core, &question(&[])), None); // it knows nobody, so that says nothing
        let mut cut = question(&["other"]);
        cut[2] |= 2; // the rest of what it knows comes in the next packet
        assert_eq!(asked(&mut core, &cut), None);
        assert_eq!(asked(&mut core, &device("b", "fe80::b").announcement(120).unwrap()), None);
        assert_eq!(asked(&mut core, &question(&["b"])), None); // only itself
    }

    #[test]
    fn what_others_know_is_no_news() {
        let (start, minutes) = (Instant::now(), |m: u64| Duration::from_secs(m * 60));
        let mut core = Core::new("lo", &[], Duration::ZERO);
        for (name, ip) in [("gone", "fe80::a"), ("here", "fe80::b")] {
            let heard = core.packet(&device(name, ip).announcement(4500).unwrap(), from(ip), start);
            assert_eq!(heard.peers.len(), 1);
        }
        for m in [1, 10, 60] {
            // One of them asks, and still knows the one that has left
            let todo = core.packet(&question(&["gone", "here", "stranger"]), from("fe80::b"), start + minutes(m));
            let heard: Vec<&str> = todo.peers.iter().map(|p| p.instance_id.as_str()).collect();
            assert_eq!(heard, ["here"], "after {m} min");
            assert!(todo.send.is_empty(), "nothing to ask about the stranger");
        }
        // Nor can a question say goodbye for others
        let mut goodbye = device("here", "fe80::b").announcement(0).unwrap();
        goodbye[2] = 0;
        assert!(core.packet(&goodbye, from("fe80::c"), start + minutes(61)).gone.is_empty());
    }
}
