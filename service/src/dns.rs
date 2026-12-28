// SPDX-License-Identifier: GPL-2.0-only
//! DNS-SD packets (RFC 6762, RFC 6763): what we announce and ask, and what others send.
//!
//! Between here and the wire a name is text with dots between its labels. A dot inside a label (the name
//! of a computer, "Air 15.3") is written "\." and a backslash "\\", as DNS tools do.

use std::net::{Ipv4Addr, Ipv6Addr};

use indexmap::IndexMap;

use crate::error::{Error, Result};

pub const SHARE_SERVICE: &str = "_airdrop._tcp.local.";
pub const ASQUIC_SERVICE: &str = "_asquic._udp.local.";
pub const AIRPLAY_SERVICE: &str = "_airplay._tcp.local.";
pub const RAOP_SERVICE: &str = "_raop._tcp.local.";
pub const COMPANION_SERVICE: &str = "_companion-link._tcp.local.";
pub const HANDOFF_SERVICE: &str = "_aurora-handoff._tcp.local.";
pub const DISPLAY_SERVICE: &str = "_aurora-display._tcp.local.";

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_NSEC: u16 = 47;
pub const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
/// The other end shall forget what it knew under this name
const CLASS_IN_FLUSH: u16 = 0x8001;

/// What a receiver of files says it can do
pub const SHARE_FLAGS: u32 = 0x03fb;

pub type Txt = IndexMap<String, String>;

// ---------------------------------------------------------------- names

/// One label, as it is written inside a dotted name
pub fn escape_label(label: &str) -> String {
    label.replace('\\', "\\\\").replace('.', "\\.")
}

pub fn unescape_label(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        out.push(if c == '\\' { chars.next().unwrap_or(c) } else { c });
    }
    out
}

/// A name people gave their computer, as the instance name of a service: one label, so at most 63 bytes,
/// and not empty.
pub fn instance_label(name: &str) -> String {
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    let cut = name[..name.floor_char_boundary(63)].trim();
    if cut.is_empty() { "Linux".into() } else { cut.into() }
}

/// A service type as it is compared: lower case, with the dot at its end
pub fn service_type(name: &str) -> String {
    let name = name.to_lowercase();
    if name.ends_with('.') { name } else { name + "." }
}

fn put_name(out: &mut Vec<u8>, name: &str) -> Result<()> {
    let bad = || Error::bad(format!("invalid DNS name: {name:?}"));
    let mut label = String::new();
    let mut chars = name.chars().peekable();
    let mut ended = false; // by a dot
    let mut put = |label: &mut String| {
        if label.is_empty() || label.len() > 63 {
            return Err(bad());
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
        label.clear();
        Ok(())
    };
    while let Some(c) = chars.next() {
        ended = c == '.';
        match c {
            '.' => put(&mut label)?,
            '\\' => label.push(chars.next().ok_or_else(bad)?),
            c => label.push(c),
        }
    }
    if !ended {
        put(&mut label)?;
    }
    out.push(0);
    Ok(())
}

pub fn encode_name(name: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(name.len() + 2);
    put_name(&mut out, name)?;
    Ok(out)
}

/// The name at `at`, and where what follows it begins
pub fn decode_name(packet: &[u8], at: usize) -> Result<(String, usize)> {
    let short = || Error::bad("truncated DNS name");
    let (mut name, mut at, mut end) = (String::new(), at, None);
    let mut size = 0;
    loop {
        let len = *packet.get(at).ok_or_else(short)? as usize;
        match len >> 6 {
            0 if len == 0 => {
                if name.is_empty() {
                    name.push('.');
                }
                return Ok((name, end.unwrap_or(at + 1)));
            }
            0 => {
                let label = packet.get(at + 1..at + 1 + len).ok_or_else(short)?;
                // The longest name there is (RFC 1035); also what ends a loop with labels in it
                size += len + 1;
                if size > 254 {
                    return Err(Error::bad("DNS name too long"));
                }
                name += &escape_label(&String::from_utf8_lossy(label));
                name.push('.');
                at += 1 + len;
            }
            3 => {
                let low = *packet.get(at + 1).ok_or_else(short)? as usize;
                end.get_or_insert(at + 2);
                let to = (len & 0x3f) << 8 | low;
                if to >= at {
                    return Err(Error::bad("DNS name points forward")); // it is always "a prior occurrence"
                }
                at = to;
            }
            _ => return Err(Error::bad(format!("unsupported DNS label prefix 0x{len:02x}"))),
        }
    }
}

// ---------------------------------------------------------------- what we send

/// TXT strings, one zero byte if there are none
pub fn encode_txt(entries: &Txt) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in entries {
        let raw = if v.is_empty() { k.clone() } else { format!("{k}={v}") };
        let raw = &raw.as_bytes()[..raw.len().min(255)];
        out.push(raw.len() as u8);
        out.extend_from_slice(raw);
    }
    if out.is_empty() { vec![0] } else { out }
}

/// An answer being put together: first the answers, then the additional records
struct Answer {
    out: Vec<u8>,
    ttl: u32,
}

impl Answer {
    fn new(ttl: u32) -> Self {
        Answer { out: vec![0, 0, 0x84, 0, 0, 0, 0, 0, 0, 0, 0, 0], ttl } // QR and AA set
    }

    fn put(&mut self, additional: bool, name: &str, kind: u16, class: u16, data: &[u8]) -> Result<()> {
        put_name(&mut self.out, name)?;
        self.out.extend_from_slice(&kind.to_be_bytes());
        self.out.extend_from_slice(&class.to_be_bytes());
        self.out.extend_from_slice(&self.ttl.to_be_bytes());
        self.out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        self.out.extend_from_slice(data);
        self.out[if additional { 11 } else { 7 }] += 1;
        Ok(())
    }

    fn ptr(&mut self, service: &str, instance: &str) -> Result<()> {
        let data = encode_name(instance)?;
        self.put(false, service, TYPE_PTR, CLASS_IN, &data)
    }

    fn srv(&mut self, instance: &str, host: &str, port: u16) -> Result<()> {
        let mut data = vec![0; 4];
        data.extend_from_slice(&port.to_be_bytes());
        put_name(&mut data, host)?;
        self.put(false, instance, TYPE_SRV, CLASS_IN_FLUSH, &data)
    }

    /// NSEC as mDNS uses it (RFC 6762 6.1): these types and no others exist under this name. A Mac without
    /// it keeps asking for the A record of a host that has none, and never connects.
    fn only(&mut self, name: &str, types: &[u16]) -> Result<()> {
        let mut bits = vec![0u8; types.iter().max().map_or(0, |t| *t as usize / 8 + 1)];
        for t in types {
            bits[*t as usize / 8] |= 0x80 >> (t % 8);
        }
        let mut data = encode_name(name)?;
        data.extend_from_slice(&[0, bits.len() as u8]);
        data.extend_from_slice(&bits);
        self.put(true, name, TYPE_NSEC, CLASS_IN_FLUSH, &data)
    }
}

/// A service of ours, and everything a packet that announces it needs
#[derive(Clone, Debug)]
pub struct Service {
    pub service_type: String,
    /// Its name, already escaped
    pub instance: String,
    /// "name.local."
    pub host: String,
    pub ipv6: Ipv6Addr,
    pub ipv4: Option<Ipv4Addr>,
    pub port: u16,
    pub txt: Txt,
    /// The same receiver over HTTP/3: instance and port
    pub quic: Option<(String, u16)>,
}

impl Service {
    pub fn full_name(&self) -> String {
        format!("{}.{}", self.instance, self.service_type)
    }

    /// Announce it; with a ttl of 0, say goodbye.
    pub fn announcement(&self, ttl: u32) -> Result<Vec<u8>> {
        let full = self.full_name();
        let quic = self.quic.as_ref().map(|(instance, port)| (format!("{instance}.{ASQUIC_SERVICE}"), *port));
        let mut a = Answer::new(ttl);
        a.ptr(&self.service_type, &full)?;
        a.srv(&full, &self.host, self.port)?;
        a.put(false, &full, TYPE_TXT, CLASS_IN_FLUSH, &encode_txt(&self.txt))?;
        a.put(false, &self.host, TYPE_AAAA, CLASS_IN_FLUSH, &self.ipv6.octets())?;
        if let Some(ip) = self.ipv4 {
            a.put(false, &self.host, TYPE_A, CLASS_IN_FLUSH, &ip.octets())?;
        }
        if let Some((name, port)) = &quic {
            a.ptr(ASQUIC_SERVICE, name)?;
            a.srv(name, &self.host, *port)?;
            a.put(false, name, TYPE_TXT, CLASS_IN_FLUSH, &[0])?;
        }
        a.only(&self.host, if self.ipv4.is_some() { &[TYPE_A, TYPE_AAAA] } else { &[TYPE_AAAA] })?;
        a.only(&full, &[TYPE_TXT, TYPE_SRV])?;
        if let Some((name, _)) = &quic {
            a.only(name, &[TYPE_TXT, TYPE_SRV])?;
        }
        Ok(a.out)
    }
}

/// One question
pub fn query(name: &str, kind: u16) -> Result<Vec<u8>> {
    let mut out = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    put_name(&mut out, name)?;
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(out)
}

// ---------------------------------------------------------------- what comes

pub fn parse_txt(mut data: &[u8]) -> Txt {
    let mut out = Txt::new();
    while let [len, rest @ ..] = data {
        let Some((entry, rest)) = rest.split_at_checked(*len as usize) else { break };
        data = rest;
        let entry = String::from_utf8_lossy(entry);
        match entry.split_once('=') {
            Some((k, v)) => drop(out.insert(k.to_lowercase(), v.into())),
            None if !entry.is_empty() => drop(out.insert(entry.to_lowercase(), String::new())),
            None => {}
        }
    }
    out
}

/// A packet taken apart, without the records we have no use for. Names are in lower case, as they are compared; `spelling` has those of services
/// as their sender wrote them. A later record of the same name and type replaces an earlier one.
#[derive(Default, Debug)]
pub struct Packet {
    pub is_response: bool,
    /// More answers that its sender knows come in the next packet
    pub more: bool,
    /// Name, type, and whether the answer may come to the asker alone
    pub questions: Vec<(String, u16, bool)>,
    /// Service type to instances, each with its ttl
    pub ptrs: IndexMap<String, Vec<(String, u32)>>,
    pub srvs: IndexMap<String, (String, u16, u32)>,
    pub txts: IndexMap<String, (Txt, u32)>,
    pub aaaas: IndexMap<String, (Ipv6Addr, u32)>,
    pub a_records: IndexMap<String, (Ipv4Addr, u32)>,
    pub spelling: IndexMap<String, String>,
}

/// Nothing if any part of the packet is damaged
pub fn parse(packet: &[u8]) -> Option<Packet> {
    let word = |at: usize| Some(u16::from_be_bytes(packet.get(at..at + 2)?.try_into().ok()?));
    let flags = word(2)?;
    let mut p = Packet { is_response: flags & 0x8000 != 0, more: flags & 0x0200 != 0, ..Packet::default() };
    let (questions, records) = (word(4)?, word(6)? as u32 + word(8)? as u32 + word(10)? as u32);
    let mut at = 12;
    for _ in 0..questions {
        let (name, end) = decode_name(packet, at).ok()?;
        at = end + 4;
        p.questions.push((name.to_lowercase(), word(end)?, word(end + 2)? & 0x8000 != 0));
    }
    for _ in 0..records {
        let (name, end) = decode_name(packet, at).ok()?;
        let kind = word(end)?;
        let ttl = u32::from_be_bytes(packet.get(end + 4..end + 8)?.try_into().ok()?);
        let from = end + 10;
        at = from + word(end + 8)? as usize;
        let data = packet.get(from..at)?;
        let key = name.to_lowercase();
        match kind {
            TYPE_PTR => {
                let target = decode_name(packet, from).ok()?.0;
                let lower = target.to_lowercase();
                p.ptrs.entry(key).or_default().push((lower.clone(), ttl));
                p.spelling.insert(lower, target);
            }
            TYPE_SRV if data.len() >= 6 => {
                let host = decode_name(packet, from + 6).ok()?.0.to_lowercase();
                p.srvs.insert(key.clone(), (host, word(from + 4)?, ttl));
                p.spelling.insert(key, name);
            }
            TYPE_TXT => drop(p.txts.insert(key, (parse_txt(data), ttl))),
            TYPE_AAAA => {
                if let Ok(ip) = <[u8; 16]>::try_from(data) {
                    p.aaaas.insert(key, (ip.into(), ttl));
                }
            }
            TYPE_A => {
                if let Ok(ip) = <[u8; 4]>::try_from(data) {
                    p.a_records.insert(key, (ip.into(), ttl));
                }
            }
            _ => {}
        }
    }
    Some(p)
}
