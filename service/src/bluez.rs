// SPDX-License-Identifier: GPL-2.0-only
//! Bluetooth on Linux, straight from the kernel: the management socket (the one bluetoothd uses) to search
//! and to advertise, and the monitor socket (the one btmon uses) for what the radio hears.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use log::{debug, info, warn};

use crate::ble::{self, Ear, Nearby};
use crate::error::{Error, Result};
use crate::fds::{self, Alarm, wait};

const BTPROTO_HCI: libc::c_int = 1;
const CHANNEL_MONITOR: u16 = 2;
const CHANNEL_CONTROL: u16 = 3;
const NO_DEVICE: u16 = 0xffff;

// Management commands and events, all little-endian: number, adapter, length, then the parameters
const START_DISCOVERY: u16 = 0x0023;
const STOP_DISCOVERY: u16 = 0x0024;
const READ_ADVERTISING: u16 = 0x003d;
const ADD_ADVERTISING: u16 = 0x003e;
const REMOVE_ADVERTISING: u16 = 0x003f;
const EV_COMPLETE: u16 = 0x0001;
const EV_STATUS: u16 = 0x0002;
const EV_DEVICE_FOUND: u16 = 0x0012;
const EV_DISCOVERING: u16 = 0x0013;
/// Low energy only, public and random addresses
const SEARCH_LE: u8 = 0x06;
/// Say that we can be found
const FLAG_DISCOVERABLE: u32 = 1 << 1;

/// Between two searches; each takes the kernel about ten seconds
const SEARCH_PAUSE: Duration = Duration::from_secs(2);
const SEARCH_FAILED_PAUSE: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------- sockets

struct HciSocket(OwnedFd);

impl HciSocket {
    fn open(channel: u16) -> io::Result<Self> {
        // SAFETY: plain system calls; the address below is the kernel's struct sockaddr_hci
        unsafe {
            let fd = libc::socket(libc::AF_BLUETOOTH, libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, BTPROTO_HCI);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let socket = HciSocket(OwnedFd::from_raw_fd(fd));
            let address: [u16; 3] = [libc::AF_BLUETOOTH as u16, NO_DEVICE, channel];
            if libc::bind(fd, (&raw const address).cast(), size_of_val(&address) as libc::socklen_t) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(socket)
        }
    }

    /// Have the kernel drop what we have no use for, so that it does not wake us up.
    fn filter(&self, program: &[(u16, u8, u8, u32)]) {
        if let Err(e) = fds::filter(&self.0, program) {
            debug!("Bluetooth filter: {e}"); // what comes is checked again anyway
        }
    }

    fn read<'a>(&self, buf: &'a mut [u8]) -> io::Result<Option<&'a [u8]>> {
        fds::read(&self.0, buf)
    }

    fn command(&self, number: u16, adapter: u16, parameters: &[u8]) -> io::Result<()> {
        let mut packet = Vec::with_capacity(6 + parameters.len());
        for v in [number, adapter, parameters.len() as u16] {
            packet.extend_from_slice(&v.to_le_bytes());
        }
        packet.extend_from_slice(parameters);
        // SAFETY: the pointer and the length describe `packet`
        let n = unsafe { libc::write(self.0.as_raw_fd(), packet.as_ptr().cast(), packet.len()) };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}

/// Number, adapter and parameters of a management or monitor packet
fn split(packet: &[u8]) -> Option<(u16, u16, &[u8])> {
    let word = |at: usize| u16::from_le_bytes([packet[at], packet[at + 1]]);
    (packet.len() >= 6).then(|| (word(0), word(2), &packet[6..]))
}

/// The outcome of a command in a reply to it: nothing if this is no reply, else its status
fn outcome(number: u16, event: u16, data: &[u8]) -> Option<u8> {
    match *data {
        [low, high, status, ..] if matches!(event, EV_COMPLETE | EV_STATUS) && u16::from_le_bytes([low, high]) == number =>
            Some(status),
        _ => None,
    }
}

// ---------------------------------------------------------------- what the radio hears

/// The advertisements in one packet of the monitor socket
pub fn advertisements(packet: &[u8]) -> Vec<&[u8]> {
    const EVENT: u16 = 3;
    let mut out = Vec::new();
    let Some((EVENT, _, [0x3e, _, kind, _, reports @ ..])) = split(packet) else { return out };
    // Where in a report its length is, and what comes after its data (the signal strength)
    let (at, after) = match kind {
        0x02 => (8, 1),
        0x0d => (23, 0),
        _ => return out,
    };
    let mut rest = reports;
    while let Some(len) = rest.get(at) {
        let end = at + 1 + *len as usize;
        let Some(data) = rest.get(at + 1..end) else { break };
        out.push(data);
        rest = rest.get(end + after..).unwrap_or_default();
    }
    out
}

/// Searches for low energy devices and listens, until it is dropped
pub struct Listener {
    stop: Arc<Alarm>,
    thread: Option<JoinHandle<()>>,
}

struct Listening {
    adapter: u16,
    monitor: HciSocket,
    /// None: do not search, only listen to what others search for
    control: Option<HciSocket>,
    stop: Arc<Alarm>,
}

impl Listener {
    pub fn start(adapter: u16, search: bool, nearby: Arc<dyn Nearby>) -> Result<Self> {
        let monitor = HciSocket::open(CHANNEL_MONITOR)?;
        // An event (3, little-endian) with "low energy" (0x3e) and one of the two kinds of reports
        monitor.filter(&[
            (0x28, 0, 0, 0), (0x15, 0, 6, 0x0300), (0x30, 0, 0, 6), (0x15, 0, 4, 0x3e),
            (0x30, 0, 0, 8), (0x15, 1, 0, 0x02), (0x15, 0, 1, 0x0d), (0x06, 0, 0, 0xffff), (0x06, 0, 0, 0),
        ]);
        let control = if search { Some(HciSocket::open(CHANNEL_CONTROL)?) } else { None };
        if let Some(control) = &control {
            // A device found is what the monitor tells us already
            control.filter(&[(0x28, 0, 0, 0), (0x15, 0, 1, EV_DEVICE_FOUND.swap_bytes().into()), (0x06, 0, 0, 0), (0x06, 0, 0, 0xffff)]);
        }
        let stop = Arc::new(Alarm::new()?);
        let listening = Listening { adapter, monitor, control, stop: stop.clone() };
        let thread = std::thread::Builder::new().name(format!("ble-hci{adapter}")).spawn(move || {
            if let Err(e) = listening.run(Ear::new(nearby)) {
                warn!("Bluetooth listener: {e}");
            }
        })?;
        info!("Bluetooth: {} on hci{adapter}", if search { "searching" } else { "listening" });
        Ok(Listener { stop, thread: Some(thread) })
    }

    pub fn running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.ring();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Listening {
    fn run(&self, mut ear: Ear) -> io::Result<()> {
        let mut buf = vec![0; 4096];
        // When to search again; nothing while a search runs
        let mut search = self.control.as_ref().map(|_| Instant::now());
        let mut fds = vec![self.stop.fd(), &self.monitor.0];
        fds.extend(self.control.as_ref().map(|c| &c.0));
        loop {
            if let (Some(control), Some(at)) = (&self.control, search) && at <= Instant::now() {
                search = match control.command(START_DISCOVERY, self.adapter, &[SEARCH_LE]) {
                    Ok(()) => None,
                    Err(_) => Some(Instant::now() + SEARCH_FAILED_PAUSE),
                };
            }
            wait(&fds, search.map(|at| at.saturating_duration_since(Instant::now())));
            if self.stop.rang() {
                break;
            }
            while let Some(packet) = self.monitor.read(&mut buf)? {
                let ours = split(packet).is_some_and(|(_, adapter, _)| adapter == self.adapter);
                for data in if ours { advertisements(packet) } else { Vec::new() } {
                    ear.heard(&ble::advertised_frames(data));
                }
            }
            let Some(control) = &self.control else { continue };
            while let Some(packet) = control.read(&mut buf)? {
                let Some((event, adapter, data)) = split(packet) else { continue };
                if adapter != self.adapter {
                    continue;
                }
                if event == EV_DISCOVERING && data.get(1) == Some(&0) {
                    search = Some(Instant::now() + SEARCH_PAUSE); // over: ours, or somebody else's before it
                } else if let Some(status @ 1..) = outcome(START_DISCOVERY, event, data) {
                    debug!("Bluetooth: no search on hci{adapter}: status {status}"); // switched off, or another one is running
                    search = Some(Instant::now() + SEARCH_FAILED_PAUSE);
                }
            }
        }
        if let (Some(control), None) = (&self.control, search) {
            let _ = control.command(STOP_DISCOVERY, self.adapter, &[SEARCH_LE]);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- what we send

/// Does it, and returns what else the kernel has to say
fn ask(number: u16, adapter: u16, parameters: &[u8]) -> Result<Vec<u8>> {
    let socket = HciSocket::open(CHANNEL_CONTROL)?;
    socket.command(number, adapter, parameters)?;
    let until = Instant::now() + Duration::from_secs(5);
    let mut buf = vec![0; 1024];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() || !wait(&[&socket.0], Some(left)) {
            return Err(Error::bad("Bluetooth does not answer"));
        }
        while let Some(packet) = socket.read(&mut buf)? {
            if let Some((event, _, data)) = split(packet) && let Some(status) = outcome(number, event, data) {
                return if status == 0 { Ok(data[3..].to_vec()) } else { Err(Error::bad(format!("Bluetooth refused: status {status}"))) };
            }
        }
    }
}

/// Is this one among the running advertisements? From the kernel's list: flags (4), three limits (1 each), then how
/// many and their slots.
fn is_running(list: &[u8], slot: u8) -> bool {
    let Some([number, slots @ ..]) = list.get(7..) else { return false };
    slots.iter().take(usize::from(*number)).any(|s| *s == slot)
}

/// Sends an advertisement over and over, until it is dropped
pub struct Advertiser {
    adapter: u16,
    slot: u8,
}

impl Advertiser {
    /// `slot`: each advertisement at the same time needs one of its own, from 1
    pub fn start(adapter: u16, slot: u8, advertisement: &[u8]) -> Result<Self> {
        let _ = ask(REMOVE_ADVERTISING, adapter, &[slot]); // left behind by one that was killed
        let mut p = vec![slot];
        p.extend_from_slice(&FLAG_DISCOVERABLE.to_le_bytes());
        p.extend_from_slice(&[0, 0, 0, 0, advertisement.len() as u8, 0]); // as long and as often as usual
        p.extend_from_slice(advertisement);
        ask(ADD_ADVERTISING, adapter, &p)?;
        info!("Bluetooth: advertising on hci{adapter}");
        Ok(Advertiser { adapter, slot })
    }

    /// The kernel forgets it when the adapter restarts
    pub fn running(&self) -> bool {
        ask(READ_ADVERTISING, self.adapter, &[]).is_ok_and(|list| is_running(&list, self.slot))
    }
}

impl Drop for Advertiser {
    fn drop(&mut self) {
        if let Err(e) = ask(REMOVE_ADVERTISING, self.adapter, &[self.slot]) {
            debug!("Bluetooth: advertisement not removed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_advertisements() {
        assert!(is_running(&[0, 0, 0, 0, 31, 31, 5, 2, 3, 1], 1));
        assert!(!is_running(&[0, 0, 0, 0, 31, 31, 5, 1, 3, 1], 1)); // what comes after the list is not in it
        assert!(!is_running(&[0, 0, 0, 0, 31, 31, 5, 0], 1));
        assert!(!is_running(&[0, 0, 0, 0, 31, 31, 5], 1));
    }
}
