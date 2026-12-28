// SPDX-License-Identifier: GPL-2.0-only
//! The interface on Windows. The Wi-Fi driver has a control device beside the network adapter; it says
//! which adapter that is, and takes what goes into AWDL's own frames. Address and neighbours are the
//! system's (IP Helper). Under any other name than the usual one it is a network adapter like any other,
//! to try the rest without the driver. All of it needs an administrator.

use std::fs::{File, OpenOptions};
use std::io;
use std::net::Ipv6Addr;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::sync::Mutex;

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_Get_Device_Interface_List_SizeW, CM_Get_Device_Interface_ListW,
};
use windows_sys::Win32::Foundation::{ERROR_BUSY, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, CreateIpNetEntry2, CreateUnicastIpAddressEntry, FreeMibTable, GetIfEntry2, GetIpInterfaceEntry,
    GetIpNetEntry2, GetUnicastIpAddressEntry, GetUnicastIpAddressTable, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
    MIB_IF_ROW2, MIB_IPINTERFACE_ROW, MIB_IPNET_ROW2, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE, SetIpInterfaceEntry,
    SetIpNetEntry2,
};
use windows_sys::Win32::NetworkManagement::Ndis::{
    IfOperStatusUp, MediaConnectStateConnected, NET_IF_ADMIN_STATUS_UP, NET_LUID_LH,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET6, IpDadStatePreferred, LinkLocalAlwaysOff, NlnsPermanent, RouterDiscoveryDisabled, SOCKADDR_INET,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::core::GUID;

use super::{HEARD_WITHIN, INTERFACE, Interface, Mac, State, System, link_local};
use crate::tlv::Heard;
use crate::util::{Lock, wide};

const CONTROL_DEVICE: GUID = GUID::from_u128(0xeea928f1_9426_45cd_bdcb_7b7e4868448d);
const GET_STATUS: u32 = 0x801;
const SET_RUN: u32 = 0x802;
const SET_HOST: u32 = 0x803;
const SET_SERVICES: u32 = 0x804;
const GET_PEERS: u32 = 0x806;
const GET_SERVICES: u32 = 0x807;
/// Behind every other way out of this computer
const LAST: u32 = 9000;

pub struct Ours {
    /// Its alias, if it is not the driver's
    alias: Option<Vec<u16>>,
    /// Open as long as the interface is to run: the driver turns it off when the last handle goes, and so
    /// also when we crash
    running: Mutex<Option<File>>,
}

struct Status {
    running: bool,
    sessions: u64,
    luid: NET_LUID_LH,
    mac: Mac,
}

fn check(code: u32) -> io::Result<()> {
    if code == ERROR_SUCCESS { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

fn control_device() -> io::Result<File> {
    let mut len = 0;
    // SAFETY: the list has the length the call before asked for; both end with an empty name
    let list = unsafe {
        let flags = CM_GET_DEVICE_INTERFACE_LIST_PRESENT;
        if CM_Get_Device_Interface_List_SizeW(&mut len, &CONTROL_DEVICE, std::ptr::null(), flags) != 0 {
            return Err(io::ErrorKind::NotFound.into());
        }
        let mut list = vec![0u16; len as usize];
        if CM_Get_Device_Interface_ListW(&CONTROL_DEVICE, std::ptr::null(), list.as_mut_ptr(), len, flags) != 0 {
            return Err(io::ErrorKind::NotFound.into());
        }
        list
    };
    let first = list.split(|c| *c == 0).next().filter(|n| !n.is_empty()).ok_or(io::ErrorKind::NotFound)?;
    OpenOptions::new().read(true).write(true).share_mode(3).open(String::from_utf16_lossy(first))
}

fn ask(device: &File, function: u32, data: &[u8], room: usize) -> io::Result<Vec<u8>> {
    const NETWORK: u32 = 0x12; // FILE_DEVICE_NETWORK; buffered, any access: the device is closed to all but administrators
    let mut out = vec![0u8; room];
    let mut n = 0;
    // SAFETY: the pointers and lengths describe `data` and `out`
    let ok = unsafe {
        DeviceIoControl(device.as_raw_handle(), NETWORK << 16 | function << 2, data.as_ptr().cast(), data.len() as u32,
                        out.as_mut_ptr().cast(), out.len() as u32, &mut n, std::ptr::null_mut())
    };
    if ok == 0 {
        return Err(match io::Error::last_os_error() {
            e if e.raw_os_error() == Some(ERROR_BUSY as i32) => io::Error::new(io::ErrorKind::ResourceBusy, e),
            e => e,
        });
    }
    out.truncate(n as usize);
    Ok(out)
}

fn word<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
    data.get(at..at + N)?.try_into().ok()
}

/// u32 size, version, state, starts, channel, last error; u64 the adapter; u8 mac[6], pad[2]
fn status(data: &[u8]) -> Option<Status> {
    let number = |at| word(data, at).map(u32::from_le_bytes);
    Some(Status {
        running: number(8)? == 1, sessions: number(12)?.into(),
        luid: NET_LUID_LH { Value: u64::from_le_bytes(word(data, 24)?) }, mac: word(data, 32)?,
    })
}

fn row(luid: NET_LUID_LH) -> io::Result<MIB_IF_ROW2> {
    let mut row = MIB_IF_ROW2 { InterfaceLuid: luid, ..Default::default() };
    // SAFETY: the row says which interface it is to be filled for
    check(unsafe { GetIfEntry2(&mut row) })?;
    Ok(row)
}

fn address(ip: Ipv6Addr) -> SOCKADDR_INET {
    let mut a = SOCKADDR_INET::default();
    a.Ipv6.sin6_family = AF_INET6;
    a.Ipv6.sin6_addr.u.Byte = ip.octets();
    a
}

/// The link-local address an adapter has already
fn own_address(index: u32) -> Option<Ipv6Addr> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: the table is as long as it says, and is given back once it was read
    unsafe {
        check(GetUnicastIpAddressTable(AF_INET6, &mut table)).ok()?;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let ours = rows.iter().filter(|r| r.InterfaceIndex == index).map(|r| Ipv6Addr::from(r.Address.Ipv6.sin6_addr.u.Byte));
        let found = ours.into_iter().find(Ipv6Addr::is_unicast_link_local);
        FreeMibTable(table.cast());
        found
    }
}

impl Ours {
    pub fn new(name: &str) -> Ours {
        let alias = (name != INTERFACE).then(|| wide(name));
        Ours { alias, running: Mutex::default() }
    }

    fn ask(&self, function: u32, data: &[u8], room: usize) -> io::Result<Vec<u8>> {
        if self.alias.is_some() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let mut running = self.running.hold();
        let answer = match &*running {
            Some(device) => ask(device, function, data, room),
            None => ask(&control_device()?, function, data, room),
        };
        if running.is_some() && matches!(&answer, Err(e) if e.kind() != io::ErrorKind::ResourceBusy) && control_device().is_err() {
            *running = None; // the driver went, or was replaced: do not hold on to what is left of it
        }
        answer
    }

    fn status(&self) -> Option<Status> {
        status(&self.ask(GET_STATUS, &[], 64).ok()?)
    }

    fn row(&self) -> Option<(MIB_IF_ROW2, Option<Status>)> {
        match &self.alias {
            Some(alias) => {
                let mut luid = NET_LUID_LH::default();
                // SAFETY: the name ends with a zero
                check(unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) }).ok()?;
                Some((row(luid).ok()?, None))
            }
            None => {
                let status = self.status()?;
                Some((row(status.luid).ok()?, Some(status)))
            }
        }
    }
}

impl System for Ours {
    fn find(&self) -> Option<Interface> {
        let (row, status) = self.row()?;
        let mac = status.map_or_else(|| word(&row.PhysicalAddress, 0), |s| Some(s.mac))?;
        let ipv6 = match self.alias {
            Some(_) => own_address(row.InterfaceIndex)?,
            None => link_local(mac),
        };
        let name = row.Alias.split(|c| *c == 0).next().unwrap_or_default();
        Some(Interface { name: String::from_utf16_lossy(name), index: row.InterfaceIndex, mac, ipv6 })
    }

    fn state(&self) -> State {
        let Some((row, status)) = self.row() else { return State::default() };
        State {
            index: row.InterfaceIndex,
            up: status.map_or(row.AdminStatus == NET_IF_ADMIN_STATUS_UP, |s| s.running),
            carrier: row.MediaConnectState == MediaConnectStateConnected && row.OperStatus == IfOperStatusUp,
        }
    }

    fn why_not(&self) -> (String, String) {
        if self.alias.is_some() {
            return ("There is no such network adapter, or it has no IPv6 address".into(), String::new());
        }
        let why = match control_device() {
            Ok(_) => "The Wi-Fi driver did not make its AWDL adapter",
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "AWDL needs administrator rights here",
            Err(_) => "The Wi-Fi driver of this computer has no AWDL",
        };
        (why.into(), "A Mac with Apple's N1 chip and a newer Wi-Fi driver".into())
    }

    fn set_up(&self, on: bool) -> io::Result<()> {
        if self.alias.is_some() {
            return Ok(()); // it is what it is
        }
        let mut running = self.running.hold();
        if on {
            let device = match running.take() {
                Some(device) => device,
                None => control_device()?,
            };
            ask(&device, SET_RUN, &1u32.to_le_bytes(), 0)?;
            *running = Some(device);
        } else if let Some(device) = running.take() {
            ask(&device, SET_RUN, &0u32.to_le_bytes(), 0)?;
        }
        Ok(())
    }

    /// Without an address nothing is sent on it. The system is not to give it one of its own either.
    fn silence(&self, on: bool) {
        if self.alias.is_none() && on && let Some((row, _)) = self.row() && let Err(e) = ours_alone(row.InterfaceLuid) {
            log::debug!("IPv6 on the AWDL adapter: {e}");
        }
    }

    /// Without looking for others that have it: only one device can have the MAC it is made of.
    fn set_address(&self, on: &Interface) -> io::Result<()> {
        let Some((row, Some(_))) = self.row() else { return Ok(()) };
        ours_alone(row.InterfaceLuid)?;
        let mut a = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: the first call fills in what we leave as it is
        let code = unsafe {
            InitializeUnicastIpAddressEntry(&mut a);
            a.Address = address(on.ipv6);
            a.InterfaceLuid = row.InterfaceLuid;
            a.OnLinkPrefixLength = 64;
            a.DadState = IpDadStatePreferred;
            CreateUnicastIpAddressEntry(&a)
        };
        if code == ERROR_OBJECT_ALREADY_EXISTS { Ok(()) } else { check(code) }
    }

    fn usable(&self, on: &Interface) -> bool {
        let mut a = MIB_UNICASTIPADDRESS_ROW { Address: address(on.ipv6), InterfaceIndex: on.index, ..Default::default() };
        // SAFETY: the row says which address it is to be filled for
        check(unsafe { GetUnicastIpAddressEntry(&mut a) }).is_ok() && a.DadState == IpDadStatePreferred
    }

    fn set_host(&self, label: &str) -> io::Result<()> {
        self.ask(SET_HOST, label.as_bytes(), 0).map(drop)
    }

    fn set_services(&self, tlvs: &[u8]) -> io::Result<()> {
        self.ask(SET_SERVICES, tlvs, 0).map(drop)
    }

    fn peers(&self) -> Vec<Mac> {
        // mac[6], signal strength, pad, u32 the time since it was heard in ms
        let list = self.ask(GET_PEERS, &[], 12 * 256).unwrap_or_default();
        list.chunks_exact(12).filter(|p| word(p, 8).map(u32::from_le_bytes).is_some_and(|age| age <= HEARD_WITHIN))
            .filter_map(|p| word(p, 0)).collect()
    }

    fn services(&self) -> Vec<Heard> {
        records(&self.ask(GET_SERVICES, &[], 64 << 10).unwrap_or_default())
    }

    fn sessions(&self) -> Option<u64> {
        self.status().map(|s| s.sessions)
    }

    fn present(&self) -> bool {
        self.state().index != 0
            || self.alias.is_none() && control_device().is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
    }

    fn report(&self) -> String {
        self.status().map(|s| format!("running={} starts={}", s.running as u8, s.sessions)).unwrap_or_default()
    }
}

/// u16 size of the record, mac[6], u8 type, u8 length of host, u16 of name, u16 of data, then the three
fn records(mut data: &[u8]) -> Vec<Heard> {
    let mut out = Vec::new();
    while let Some(size) = word(data, 0).map(u16::from_le_bytes) {
        let Some((r, rest)) = data.split_at_checked(size as usize).filter(|(r, _)| r.len() >= 14) else { break };
        data = rest;
        let length = |at| word(r, at).map_or(0, |l| u16::from_le_bytes(l) as usize);
        let (host, name, value) = (r[9] as usize, length(10), length(12));
        let piece = |from: usize, len: usize| Some(r.get(from..from + len)?.to_vec());
        let record = || {
            Some(Heard {
                mac: word(r, 2)?, kind: r[8].into(), host: String::from_utf8_lossy(&piece(14, host)?).into(),
                name: piece(14 + host, name)?, data: piece(14 + host + name, value)?,
            })
        };
        out.extend(record());
    }
    out
}

/// Only what we put on this adapter: no address of the system's own, no router, never the way out
fn ours_alone(luid: NET_LUID_LH) -> io::Result<()> {
    let mut i = MIB_IPINTERFACE_ROW::default();
    // SAFETY: the row says which interface it is for, and is filled before we change some of it
    unsafe {
        InitializeIpInterfaceEntry(&mut i);
        i.Family = AF_INET6;
        i.InterfaceLuid = luid;
        check(GetIpInterfaceEntry(&mut i))?;
        i.LinkLocalAddressBehavior = LinkLocalAlwaysOff;
        i.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        i.DadTransmits = 0;
        i.UseAutomaticMetric = false;
        i.Metric = LAST;
        i.DisableDefaultRoutes = true;
        check(SetIpInterfaceEntry(&mut i))
    }
}

// ------------------------------------------------------------------------------------------- neighbours

fn entry(on: &Interface, ip: Ipv6Addr) -> MIB_IPNET_ROW2 {
    MIB_IPNET_ROW2 { Address: address(ip), InterfaceIndex: on.index, ..Default::default() }
}

pub fn set_neighbor(on: &Interface, ip: Ipv6Addr, mac: Mac) -> io::Result<()> {
    let mut e = entry(on, ip);
    e.PhysicalAddress[..6].copy_from_slice(&mac);
    e.PhysicalAddressLength = 6;
    e.State = NlnsPermanent;
    // SAFETY: a complete row
    check(match unsafe { CreateIpNetEntry2(&e) } {
        ERROR_OBJECT_ALREADY_EXISTS => unsafe { SetIpNetEntry2(&e) },
        code => code,
    })
}

/// What the system has learned about it: whoever wants to talk to us asks for our MAC first, and gives
/// its own with that.
pub fn neighbor(on: &Interface, ip: Ipv6Addr) -> Option<Mac> {
    let mut e = entry(on, ip);
    // SAFETY: the row says which entry it is to be filled for
    check(unsafe { GetIpNetEntry2(&mut e) }).ok()?;
    (e.PhysicalAddressLength == 6).then(|| word(&e.PhysicalAddress, 0)).flatten().filter(|m| *m != [0; 6])
}

/// Not needed: the system tells (`neighbor`)
pub struct Learner;

impl Learner {
    pub fn start(_on: &Interface, _tell: Box<dyn Fn(Ipv6Addr, Mac) + Send>) -> io::Result<Learner> {
        Ok(Learner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_driver_says() {
        let mut data = vec![0u8; 40];
        for (at, v) in [(0, 40u32), (4, 1), (8, 1), (12, 3), (16, 149)] {
            data[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        data[24..32].copy_from_slice(&7u64.to_le_bytes());
        data[32..38].copy_from_slice(&[2, 0, 0x5e, 0, 0, 1]);
        let s = status(&data).unwrap();
        // SAFETY: both views of a LUID are plain numbers
        assert_eq!((s.running, s.sessions, unsafe { s.luid.Value }, s.mac), (true, 3, 7, [2, 0, 0x5e, 0, 0, 1]));
        assert!(status(&data[..30]).is_none());

        let mut r = vec![20, 0, 2, 0, 0x5e, 0, 0, 1, 12, 1, 3, 0, 2, 0];
        r.extend_from_slice(b"hnamdt");
        let one = Heard { mac: [2, 0, 0x5e, 0, 0, 1], host: "h".into(), kind: 12, name: b"nam".to_vec(), data: b"dt".to_vec() };
        assert_eq!(records(&[&r[..], &r[..]].concat()), [one.clone(), one.clone()]);
        assert_eq!(records(&[&r[..], &r[..9]].concat()), [one]);
        r[10] = 200; // longer than the record
        assert_eq!(records(&r), []);
        assert_eq!(records(&[0; 40]), []);
    }
}
