// SPDX-License-Identifier: GPL-2.0-only
//! The interface on Linux: netlink for its state, address and neighbours, and the files of the Wi-Fi
//! driver (apple_centauri) in debugfs for the rest. All of it needs root.

use std::fs;
use std::io::{self, Write};
use std::net::Ipv6Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::{Interface, Mac, State, System, link_local, parse_mac, parse_peers, parse_services, status_number};
use crate::fds::{self, Alarm};
use crate::tlv::Heard;

const DRIVER: &str = "/sys/module/apple_centauri";
const DRIVER_FILES: &str = "/sys/kernel/debug/apple_centauri";
const OPTIONS: &str = "/etc/modprobe.d/aurora-awdl.conf";

pub struct Ours {
    name: String,
}

fn attribute(name: &str, file: &str) -> io::Result<String> {
    Ok(fs::read_to_string(Path::new("/sys/class/net").join(name).join(file))?.trim().into())
}

fn index(name: &str) -> u32 {
    attribute(name, "ifindex").ok().and_then(|t| t.parse().ok()).unwrap_or(0)
}

/// A file of the driver: they are in its folder, or in one per device in there
fn driver_file(name: &str) -> io::Result<PathBuf> {
    let root = Path::new(DRIVER_FILES);
    let direct = root.join(name);
    if direct.exists() {
        return Ok(direct);
    }
    let mut folders: Vec<PathBuf> = fs::read_dir(root)?.flatten().map(|e| e.path().join(name)).collect();
    folders.sort();
    folders.into_iter().find(|f| f.exists()).ok_or_else(|| io::ErrorKind::NotFound.into())
}

fn read_driver_file(name: &str) -> String {
    driver_file(name).and_then(fs::read_to_string).unwrap_or_default()
}

/// In one piece, also when that is an empty one (which clears the services)
fn write_driver_file(name: &str, data: &[u8]) -> io::Result<()> {
    let n = fs::OpenOptions::new().write(true).open(driver_file(name)?)?.write(data)?;
    if n == data.len() { Ok(()) } else { Err(io::ErrorKind::WriteZero.into()) }
}

impl Ours {
    pub fn new(name: &str) -> Ours {
        Ours { name: name.into() }
    }
}

impl System for Ours {
    fn find(&self) -> Option<Interface> {
        let mac = parse_mac(&attribute(&self.name, "address").ok()?)?;
        Some(Interface { name: self.name.clone(), index: Some(index(&self.name)).filter(|i| *i > 0)?, mac, ipv6: link_local(mac) })
    }

    fn state(&self) -> State {
        let index = index(&self.name);
        if index == 0 {
            return State::default();
        }
        let flags = attribute(&self.name, "flags").ok().and_then(|t| u32::from_str_radix(t.trim_start_matches("0x"), 16).ok());
        State {
            index, up: flags.is_some_and(|f| f & libc::IFF_UP as u32 != 0),
            carrier: attribute(&self.name, "carrier").is_ok_and(|t| t == "1"), // cannot be read while it is off
        }
    }

    fn why_not(&self) -> (String, String) {
        let say = |why: &str, todo: &str| (why.to_string(), todo.to_string());
        let driver = Path::new(DRIVER);
        if !driver.is_dir() {
            return say("The Wi-Fi driver with AWDL (apple_centauri) is not loaded: it is for Macs with Apple's N1 chip", "");
        }
        match fs::read_to_string(driver.join("parameters/awdl_enable")).as_deref().map(str::trim) {
            Err(_) => say("The Wi-Fi driver of this kernel has no AWDL", "Install a newer kernel (aurora-silicon/linux#3462)"),
            Ok("Y" | "1") => (format!("The Wi-Fi driver did not make {}", self.name), "sudo dmesg | grep -i awdl".into()),
            Ok(_) if Path::new(OPTIONS).exists() => (
                "AWDL is turned off in the Wi-Fi driver".into(),
                format!("Restart: {OPTIONS} turns it on. If it was there at the last start already, add \
                         apple_centauri.awdl_enable=1 to the kernel's command line")),
            Ok(_) => (
                "AWDL is turned off in the Wi-Fi driver".into(),
                format!("Turn it on, then restart:\necho 'options apple_centauri awdl_enable=1' | sudo tee {OPTIONS}")),
        }
    }

    fn set_up(&self, on: bool) -> io::Result<()> {
        let mut body = vec![0u8; 4]; // any family, any type
        body.extend_from_slice(&index(&self.name).to_ne_bytes());
        body.extend_from_slice(&(if on { libc::IFF_UP as u32 } else { 0 }).to_ne_bytes());
        body.extend_from_slice(&(libc::IFF_UP as u32).to_ne_bytes()); // what is to change
        netlink(libc::RTM_NEWLINK, 0, &body)
    }

    /// Without IPv6 nothing is sent on it
    fn silence(&self, on: bool) {
        let file = format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", self.name);
        if let Err(e) = fs::write(&file, if on { "1" } else { "0" }) {
            log::debug!("{file}: {e}");
        }
    }

    /// The system gives it this address too, but looks for others that have it first. Only one device can
    /// have the MAC it is made of.
    fn set_address(&self, on: &Interface) -> io::Result<()> {
        const LINK: u8 = 253;
        let mut body = vec![libc::AF_INET6 as u8, 64, libc::IFA_F_NODAD as u8, LINK];
        body.extend_from_slice(&on.index.to_ne_bytes());
        for kind in [libc::IFA_LOCAL, libc::IFA_ADDRESS] {
            attach(&mut body, kind, &on.ipv6.octets());
        }
        netlink(libc::RTM_NEWADDR, libc::NLM_F_CREATE | libc::NLM_F_REPLACE, &body)
    }

    fn usable(&self, on: &Interface) -> bool {
        // Address, index, prefix length, scope and flags in hex, then the name
        const TENTATIVE: u32 = 0x40;
        let address = crate::util::hex(&on.ipv6.octets());
        fs::read_to_string("/proc/net/if_inet6").unwrap_or_default().lines().any(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            matches!(f[..], [a, i, _, _, flags, ..] if a == address && u32::from_str_radix(i, 16) == Ok(on.index)
                     && u32::from_str_radix(flags, 16).is_ok_and(|f| f & TENTATIVE == 0))
        })
    }

    fn set_host(&self, label: &str) -> io::Result<()> {
        write_driver_file("awdl_arpa", format!("{label}\n").as_bytes())
    }

    fn set_services(&self, tlvs: &[u8]) -> io::Result<()> {
        write_driver_file("awdl_service_tlvs", tlvs)
    }

    fn peers(&self) -> Vec<Mac> {
        parse_peers(&read_driver_file("awdl_peers"))
    }

    fn services(&self) -> Vec<Heard> {
        parse_services(&read_driver_file("awdl_services"))
    }

    fn sessions(&self) -> Option<u64> {
        status_number(&read_driver_file("awdl_status"), "starts")
    }

    fn report(&self) -> String {
        read_driver_file("awdl_status")
    }
}

// ------------------------------------------------------------------------------------------- neighbours

pub fn set_neighbor(on: &Interface, ip: Ipv6Addr, mac: Mac) -> io::Result<()> {
    let mut body = vec![libc::AF_INET6 as u8, 0, 0, 0];
    body.extend_from_slice(&on.index.to_ne_bytes());
    body.extend_from_slice(&libc::NUD_PERMANENT.to_ne_bytes());
    body.extend_from_slice(&[0, 0]);
    attach(&mut body, libc::NDA_DST, &ip.octets());
    attach(&mut body, libc::NDA_LLADDR, &mac);
    netlink(libc::RTM_NEWNEIGH, libc::NLM_F_CREATE | libc::NLM_F_REPLACE, &body)
}

/// What the system knows about it: nothing that `Learner` does not
pub fn neighbor(_on: &Interface, _ip: Ipv6Addr) -> Option<Mac> {
    None
}

/// Hears which address belongs to which MAC, from the packets that introduce a device
pub struct Learner {
    stop: Arc<Alarm>,
    thread: Option<JoinHandle<()>>,
}

/// Classic BPF for whole IPv6 frames: only ICMPv6 (neighbour discovery), mDNS and the first packet of a TCP
/// connection. Without it every packet of a transfer would be copied to us.
const INTRODUCTIONS: [(u16, u8, u8, u32); 11] = [
    (0x30, 0, 0, 20),           // next header
    (0x15, 8, 0, 58),           // ICMPv6: pass
    (0x15, 7, 0, 0),            // hop-by-hop options (multicast listener reports): pass
    (0x15, 0, 2, 6),            // TCP?
    (0x30, 0, 0, 14 + 40 + 13), // its flags
    (0x45, 4, 3, 0x02),         // SYN: pass, else drop
    (0x15, 0, 2, 17),           // UDP? else drop
    (0x28, 0, 0, 14 + 40),      // its source port
    (0x15, 1, 0, 5353),         // mDNS: pass, else drop
    (0x06, 0, 0, 0),            // drop
    (0x06, 0, 0, 128),          // pass, the first 128 bytes
];

impl Learner {
    pub fn start(on: &Interface, tell: Box<dyn Fn(Ipv6Addr, Mac) + Send>) -> io::Result<Learner> {
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // Protocol 0: nothing arrives before the bind, and so nothing slips past the filter
        // SAFETY: plain system calls; the address is a sockaddr_ll with its size
        let socket = unsafe {
            match libc::socket(libc::AF_PACKET, kind, 0) {
                -1 => return Err(io::Error::last_os_error()),
                fd => OwnedFd::from_raw_fd(fd),
            }
        };
        if let Err(e) = fds::filter(&socket, &INTRODUCTIONS) {
            log::debug!("Filter for neighbours: {e}");
        }
        // SAFETY: all zeros is a valid sockaddr_ll, and its size is given with it
        unsafe {
            let mut to: libc::sockaddr_ll = std::mem::zeroed();
            to.sll_family = libc::AF_PACKET as u16;
            to.sll_protocol = (libc::ETH_P_IPV6 as u16).to_be();
            to.sll_ifindex = on.index as i32;
            if libc::bind(socket.as_raw_fd(), (&raw const to).cast(), size_of_val(&to) as libc::socklen_t) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let stop = Arc::new(Alarm::new()?);
        let (ours, own) = (stop.clone(), on.mac);
        let run = move || {
            let mut buf = [0; 128];
            loop {
                fds::wait(&[ours.fd(), &socket], None);
                if ours.rang() {
                    return;
                }
                loop {
                    match fds::read(&socket, &mut buf) {
                        Ok(Some(packet)) => {
                            if let Some((ip, mac)) = introduced(packet).filter(|(_, mac)| *mac != own) {
                                tell(ip, mac);
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            // The interface went down; it works again once that is back up
                            fds::wait(&[ours.fd()], Some(Duration::from_secs(1)));
                            break;
                        }
                    }
                }
            }
        };
        let thread = thread::Builder::new().name("awdl-neighbours".into()).spawn(run)?;
        Ok(Learner { stop, thread: Some(thread) })
    }
}

impl Drop for Learner {
    fn drop(&mut self) {
        self.stop.ring();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The address and the MAC a frame comes from
fn introduced(frame: &[u8]) -> Option<(Ipv6Addr, Mac)> {
    let mac: Mac = frame.get(6..12)?.try_into().ok()?;
    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(frame.get(22..38)?).ok()?);
    (frame.len() >= 54 && mac != [0; 6] && mac[0] & 1 == 0 && ip.is_unicast_link_local()).then_some((ip, mac))
}

// ---------------------------------------------------------------------------------------------- netlink

fn attach(body: &mut Vec<u8>, kind: u16, data: &[u8]) {
    body.extend_from_slice(&(4 + data.len() as u16).to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(data);
    body.resize(body.len().next_multiple_of(4), 0);
}

/// One request to the kernel's network side, and its answer
fn netlink(kind: u16, flags: libc::c_int, body: &[u8]) -> io::Result<()> {
    const HEADER: usize = 16;
    let mut request = Vec::with_capacity(HEADER + body.len());
    request.extend_from_slice(&((HEADER + body.len()) as u32).to_ne_bytes());
    request.extend_from_slice(&kind.to_ne_bytes());
    request.extend_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_ACK | flags) as u16).to_ne_bytes());
    request.extend_from_slice(&[0; 8]); // number and sender
    request.extend_from_slice(body);
    let mut answer = [0u8; 4096];
    // SAFETY: plain system calls; the pointers and lengths describe `request` and `answer`
    let n = unsafe {
        let socket = match libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) {
            -1 => return Err(io::Error::last_os_error()),
            fd => OwnedFd::from_raw_fd(fd),
        };
        if libc::send(socket.as_raw_fd(), request.as_ptr().cast(), request.len(), 0) < 0 {
            return Err(io::Error::last_os_error());
        }
        // The request has been carried out when send() returns, its answer is there
        libc::recv(socket.as_raw_fd(), answer.as_mut_ptr().cast(), answer.len(), libc::MSG_DONTWAIT)
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    match answer.get(HEADER..HEADER + 4).filter(|_| n as usize >= HEADER + 4) {
        Some(code) => match i32::from_ne_bytes(code.try_into().unwrap()) {
            0 => Ok(()),
            code => Err(io::Error::from_raw_os_error(-code)),
        },
        None => Err(io::ErrorKind::InvalidData.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kernel_answers() {
        // Not allowed, or no such interface: an answer, and the right kind of one
        let e = Ours::new("no-such-if").set_up(true).unwrap_err();
        assert!(matches!(e.raw_os_error(), Some(libc::EPERM | libc::ENODEV | libc::EINVAL)), "{e}");
        assert!(Ours::new("lo").state().up);
        assert_eq!(Ours::new("no-such-if").state(), State::default());
    }

    #[test]
    fn who_sent_a_frame() {
        let mut frame = vec![0; 60];
        frame[6..12].copy_from_slice(&[2, 0, 0x5e, 0, 0, 1]);
        frame[22..38].copy_from_slice(&"fe80::7".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(introduced(&frame), Some(("fe80::7".parse().unwrap(), [2, 0, 0x5e, 0, 0, 1])));
        assert_eq!(introduced(&frame[..50]), None);
        frame[6] = 0x33; // a group is nobody
        assert_eq!(introduced(&frame), None);
    }
}
