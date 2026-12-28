// SPDX-License-Identifier: GPL-2.0-only
//! Being found on the local network

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use crate::dns::{self, Txt};
use crate::mdns::{Core, Mdns};
use crate::sidecar::networks;
use crate::{Result, util::unhex};

pub const CLIP_SERVICE: &str = "_aurora-clip._tcp.local.";

/// The interface that others on the local network reach us on
#[derive(Clone, Debug, PartialEq)]
pub struct Lan {
    pub name: String,
    pub index: u32,
    pub ipv4: Option<Ipv4Addr>,
    /// The link-local one
    pub ipv6: Ipv6Addr,
}

/// That of the default route. A VPN may have the first of them, but nobody is found there.
pub fn lan() -> Option<Lan> {
    let read = |path| fs::read_to_string(path).unwrap_or_default();
    let found = pick(&read("/proc/net/route"), &read("/proc/net/if_inet6"))?;
    let ipv4 = networks().into_iter().find(|(name, _)| *name == found.name).map(|(_, ip)| ip);
    Some(Lan { ipv4, ..found })
}

fn pick(routes: &str, addresses: &str) -> Option<Lan> {
    let mut routes: Vec<(u32, &str)> = routes.lines().skip(1).filter_map(|line| {
        let of: Vec<_> = line.split_whitespace().collect();
        let everywhere = of.get(1) == Some(&"00000000") && of.get(7) == Some(&"00000000");
        Some((of.get(6)?.parse().ok()?, *of.first()?)).filter(|_| everywhere)
    }).collect();
    routes.sort();
    routes.into_iter().find_map(|(_, wanted)| addresses.lines().find_map(|line| {
        let of: Vec<_> = line.split_whitespace().collect();
        let [ip, index, _, "20", flags, name] = of[..] else { return None };
        let unusable = u32::from_str_radix(flags, 16).ok()? & (libc::IFA_F_TENTATIVE | libc::IFA_F_DADFAILED) != 0;
        let ip: [u8; 16] = unhex(ip)?.try_into().ok()?;
        (name == wanted && !unusable).then_some(Lan { name: name.into(), index: u32::from_str_radix(index, 16).ok()?, ipv4: None, ipv6: ip.into() })
    }))
}

/// Says there where we are. It ends when it is dropped.
pub struct Beacon(Mdns);

impl Beacon {
    pub fn start(on: &Lan, id: &str, port: u16, txt: Txt) -> Result<Beacon> {
        let id = &id[..id.len().min(16)];
        let mdns = Mdns::start(Core::new(&on.name, &[], Duration::from_secs(20)), on.index, Arc::new(()))?;
        mdns.publish(dns::Service {
            service_type: CLIP_SERVICE.into(), instance: id.into(), host: format!("aurora-{}.local.", &id[..id.len().min(8)]),
            ipv6: on.ipv6, ipv4: on.ipv4, port, txt, quic: None,
        })?;
        Ok(Beacon(mdns))
    }
}

impl Drop for Beacon {
    fn drop(&mut self) {
        self.0.withdraw(CLIP_SERVICE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_others_are() {
        let routes = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
            wlan0\t00000000\t010200C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            tun0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\n\
            eth0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            br0\t0002A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
        let addresses = "00000000000000000000000000000001 01 80 10 80 lo\n\
            20010db8000000000000000000000003 03 40 00 00 eth0\n\
            fe800000000000000000000000000003 03 40 20 80 eth0\n\
            fe800000000000000000000000000004 0b 40 20 80 wlan0\n\
            fe800000000000000000000000000005 05 40 20 80 br0\n";
        let found = pick(routes, addresses).unwrap();
        assert_eq!((found.name.as_str(), found.index, found.ipv6), ("eth0", 3, "fe80::3".parse().unwrap()));
        // Not ready yet
        assert_eq!(pick(routes, &addresses.replace("20 80 eth0", "20 c0 eth0")).unwrap().index, 11);
        assert_eq!(pick("", addresses), None);
        assert_eq!(pick(routes, "nonsense\n\n"), None);
    }
}
