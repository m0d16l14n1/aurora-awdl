// SPDX-License-Identifier: GPL-2.0-only
//! Services inside AWDL's own frames: every device repeats its few there, so others see them before
//! anything was asked over mDNS. They are DNS records with a short form for the usual endings.

use std::collections::BTreeSet;
use std::time::Instant;

use indexmap::IndexMap;

use crate::dns::{self, ASQUIC_SERVICE, SHARE_SERVICE, Txt};
use crate::link::{Mac, link_local, mac_text};
use crate::mdns::{SharePeer, number};
use crate::{Error, Result};

/// What fits into a frame
pub const MAX: usize = 220;
const SERVICE_RESPONSE: u8 = 2;
const ENDINGS: [(&str, u16); 3] = [("_tcp.local.", 0xc015), ("_udp.local.", 0xc017), ("local.", 0xc00c)];

pub fn encode_name(name: &str) -> Result<Vec<u8>> {
    let name = format!("{}.", name.trim_end_matches('.'));
    let short = ENDINGS.iter().find_map(|(ending, code)| Some((name.strip_suffix(ending)?.strip_suffix('.')?, *code)));
    let (labels, end) = match short {
        Some((labels, code)) => (labels, code.to_be_bytes().to_vec()),
        None => (name.trim_end_matches('.'), vec![0]),
    };
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in labels.split('.').filter(|_| !labels.is_empty()) {
        if !(1..64).contains(&label.len()) {
            return Err(Error::bad(format!("unusable service name {name:?}")));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.extend(end);
    Ok(out)
}

/// As much of a name as can be read; empty if there is none
pub fn decode_name(mut raw: &[u8]) -> String {
    let mut out = String::new();
    while let Some((len, rest)) = raw.split_first().filter(|(len, _)| **len > 0) {
        if len & 0xc0 == 0xc0 {
            let code = rest.first().map(|low| u16::from_be_bytes([*len, *low]));
            if let Some((ending, _)) = ENDINGS.iter().find(|(_, c)| Some(*c) == code) {
                out += ending;
            }
            break;
        }
        let Some((label, rest)) = rest.split_at_checked(*len as usize) else { break };
        out += &String::from_utf8_lossy(label);
        out.push('.');
        raw = rest;
    }
    out
}

/// What we put into our frames: that we take files, on which host and port. `quic` is the instance of
/// our HTTP/3 receiver, of which a Mac adds no more than the name.
pub fn share_services(instance: &str, host: &str, port: u16, flags: u32, quic: Option<&str>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut add = |name: &str, kind: u16, data: &[u8]| -> Result<()> {
        let name = encode_name(name)?;
        out.push(SERVICE_RESPONSE);
        out.extend_from_slice(&((name.len() + data.len() + 6) as u16).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&name);
        out.extend_from_slice(&[kind as u8, 0]);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(data);
        Ok(())
    };
    let full = format!("{instance}.{SHARE_SERVICE}");
    add(SHARE_SERVICE, dns::TYPE_PTR, &encode_name(&full)?)?;
    let mut srv = vec![0, 0, 0, 0];
    srv.extend_from_slice(&port.to_be_bytes());
    srv.extend(encode_name(&format!("{host}.local."))?);
    add(&full, dns::TYPE_SRV, &srv)?;
    add(&full, dns::TYPE_TXT, &dns::encode_txt(&Txt::from([("flags".into(), flags.to_string())])))?;
    if let Some(quic) = quic {
        add(ASQUIC_SERVICE, dns::TYPE_PTR, &encode_name(&format!("{quic}.{ASQUIC_SERVICE}"))?)?;
    }
    if out.len() > MAX {
        return Err(Error::bad(format!("the services take {} bytes, more than a frame has room for", out.len())));
    }
    Ok(out)
}

/// One record out of another device's frames
#[derive(Clone, Debug, PartialEq)]
pub struct Heard {
    pub mac: Mac,
    /// The name it gives itself in there, if it does
    pub host: String,
    pub kind: u16,
    pub name: Vec<u8>,
    pub data: Vec<u8>,
}

/// The devices that take files, from what was heard
pub fn peers(heard: &[Heard], ifname: &str, now: Instant) -> Vec<SharePeer> {
    #[derive(Default)]
    struct Device<'a> {
        host: &'a str,
        instances: BTreeSet<String>,
        srvs: IndexMap<String, (String, u16)>,
        txts: IndexMap<String, Txt>,
    }
    let mut devices: IndexMap<Mac, Device> = IndexMap::new();
    for h in heard {
        let name = decode_name(&h.name).to_lowercase();
        if name.is_empty() {
            continue;
        }
        let d = devices.entry(h.mac).or_default();
        if !h.host.is_empty() {
            d.host = &h.host;
        }
        match h.kind {
            dns::TYPE_PTR if name == SHARE_SERVICE => {
                d.instances.extend(Some(decode_name(&h.data).to_lowercase()).filter(|t| !t.is_empty()));
            }
            dns::TYPE_SRV if h.data.len() >= 6 => {
                let port = u16::from_be_bytes([h.data[4], h.data[5]]);
                if port > 0 {
                    if name.strip_suffix(SHARE_SERVICE).is_some_and(|n| n.ends_with('.')) {
                        d.instances.insert(name.clone());
                    }
                    d.srvs.insert(name, (decode_name(&h.data[6..]).to_lowercase(), port));
                }
            }
            dns::TYPE_TXT => drop(d.txts.insert(name, dns::parse_txt(&h.data))),
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (mac, d) in devices {
        for name in d.instances {
            let Some((host, port)) = d.srvs.get(&name) else { continue };
            let host = match (host.as_str(), d.host) {
                ("", "") => format!("{}.local.", mac_text(mac).replace(':', "")),
                ("", own) => format!("{own}.local."),
                (host, _) => host.into(),
            };
            out.push(SharePeer {
                instance_id: name.strip_suffix(SHARE_SERVICE).and_then(|n| n.strip_suffix('.')).unwrap_or(&name).into(),
                flags: d.txts.get(&name).and_then(|t| t.get("flags")).map_or(0, |f| number(f)),
                service_name: name, host_name: host, ipv6: link_local(mac), port: *port, ifname: ifname.into(), last_seen: now,
            });
        }
    }
    out
}
