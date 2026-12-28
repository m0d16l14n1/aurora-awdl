// SPDX-License-Identifier: GPL-2.0-only
//! The short Bluetooth frames with which Apple devices make themselves known nearby: what is in them.
//! bluez.rs sends and hears them on Linux, bluetooth/windows.rs on Windows.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::util::{hex, sha256};

/// Apple's company number, in front of these frames
pub const COMPANY: u16 = 0x004c;
/// An advertisement's "manufacturer data"
const AD_MANUFACTURER: u8 = 0xff;

pub const WAKE: u8 = 0x05;
pub const AIRPLAY_TARGET: u8 = 0x09;
pub const AIRPLAY_SOURCE: u8 = 0x0a;
pub const HANDOFF: u8 = 0x0c;
pub const NEARBY_INFO: u8 = 0x10;

const WAKE_LEN: usize = 18;
/// A sender repeats its frame many times a second
const WAKE_PAUSE: Duration = Duration::from_secs(2);

/// One of the frames in an advertisement: its type and what is in it
#[derive(Clone, Debug, PartialEq)]
pub struct Frame {
    pub kind: u8,
    pub body: Vec<u8>,
}

impl Frame {
    pub fn name(&self) -> String {
        match self.kind {
            WAKE => "awdl-wake".into(),
            AIRPLAY_TARGET => "airplay-target".into(),
            AIRPLAY_SOURCE => "airplay-source".into(),
            HANDOFF => "handoff".into(),
            NEARBY_INFO => "nearby-info".into(),
            other => format!("type-0x{other:02x}"),
        }
    }
}

/// Who wants to hear them. Called from the listening thread.
pub trait Nearby: Send + Sync {
    /// Somebody nearby wants to share something; at most once in two seconds
    fn wake(&self, _wake: &Wake) {}
    /// Every frame there is
    fn frame(&self, _frame: &Frame) {}
}

/// Tells one of those what was heard
pub struct Ear {
    nearby: Arc<dyn Nearby>,
    last_wake: Option<Instant>,
}

impl Ear {
    pub fn new(nearby: Arc<dyn Nearby>) -> Ear {
        Ear { nearby, last_wake: None }
    }

    pub fn heard(&mut self, frames: &[Frame]) {
        for frame in frames {
            self.nearby.frame(frame);
            if let Some(wake) = Wake::from(frame) && self.last_wake.is_none_or(|t| t.elapsed() >= WAKE_PAUSE) {
                self.last_wake = Some(Instant::now());
                // The hashes tell one sender's frames from another's
                log::info!("Bluetooth: woken up (v{}, hashes {})", wake.version, wake.hashes.map(|h| hex(&h)).join(","));
                self.nearby.wake(&wake);
            }
        }
    }
}

/// "Turn your Wi-Fi link on, I have something to share", with a hint at who is asking: the first two
/// bytes of the SHA-256 of up to four of their addresses.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Wake {
    pub version: u8,
    pub hashes: [[u8; 2]; 4],
    pub trailer: u8,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AirPlayTarget {
    pub flags: u8,
    pub seed: u8,
    pub ipv4: Ipv4Addr,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Handoff {
    pub clipboard_ready: bool,
    pub sequence: u16,
    pub tag: u8,
    pub encrypted: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NearbyInfo {
    pub activity: u8,
    pub status: u8,
    pub data: u8,
    pub tag: Vec<u8>,
}

pub fn contact_hash(identifier: &str) -> [u8; 2] {
    let blank = |c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c); // as the Python version
    let hash = sha256(identifier.trim_matches(blank).to_lowercase().as_bytes());
    [hash[0], hash[1]]
}

/// A whole advertisement around one frame
fn advertisement(kind: u8, body: &[u8]) -> Vec<u8> {
    let [low, high] = COMPANY.to_le_bytes();
    let mut out = vec![body.len() as u8 + 5, AD_MANUFACTURER, low, high, kind, body.len() as u8];
    out.extend_from_slice(body);
    out
}

impl Wake {
    pub fn new(identifiers: &[&str]) -> Self {
        let mut wake = Wake { version: 1, ..Wake::default() };
        for (slot, id) in wake.hashes.iter_mut().zip(identifiers) {
            *slot = contact_hash(id);
        }
        wake
    }

    pub fn advertisement(&self) -> Vec<u8> {
        let mut body = [0; WAKE_LEN];
        body[8] = self.version;
        body[9..17].copy_from_slice(self.hashes.as_flattened());
        body[17] = self.trailer;
        advertisement(WAKE, &body)
    }

    pub fn from(frame: &Frame) -> Option<Self> {
        let body: &[u8; WAKE_LEN] = frame.body.as_slice().try_into().ok().filter(|_| frame.kind == WAKE)?;
        let hash = |i: usize| [body[9 + 2 * i], body[10 + 2 * i]];
        Some(Wake { version: body[8], hashes: [hash(0), hash(1), hash(2), hash(3)], trailer: body[17] })
    }
}

impl AirPlayTarget {
    pub fn advertisement(&self) -> Vec<u8> {
        advertisement(AIRPLAY_TARGET, &[&[self.flags, self.seed][..], &self.ipv4.octets()].concat())
    }

    pub fn from(frame: &Frame) -> Option<Self> {
        match frame.body[..] {
            [flags, seed, a, b, c, d, ..] if frame.kind == AIRPLAY_TARGET =>
                Some(AirPlayTarget { flags, seed, ipv4: [a, b, c, d].into() }),
            _ => None,
        }
    }
}

impl Handoff {
    pub fn from(frame: &Frame) -> Option<Self> {
        match frame.body[..] {
            [flags, low, high, tag, ref encrypted @ ..] if frame.kind == HANDOFF => Some(Handoff {
                clipboard_ready: flags & 0x08 != 0, sequence: u16::from_le_bytes([low, high]), tag, encrypted: encrypted.into(),
            }),
            _ => None,
        }
    }
}

impl NearbyInfo {
    pub fn from(frame: &Frame) -> Option<Self> {
        match frame.body[..] {
            [first, data, ref tag @ ..] if frame.kind == NEARBY_INFO =>
                Some(NearbyInfo { activity: first & 15, status: first >> 4, data, tag: tag.into() }),
            _ => None,
        }
    }
}

/// The frames behind the company number, up to the first that is cut off
pub fn frames(mut data: &[u8]) -> Vec<Frame> {
    let mut out = Vec::new();
    while let [kind, len, rest @ ..] = data {
        let Some((body, rest)) = rest.split_at_checked(*len as usize) else { break };
        out.push(Frame { kind: *kind, body: body.into() });
        data = rest;
    }
    out
}

/// The same for a whole advertisement, which can hold other things too
pub fn advertised_frames(mut data: &[u8]) -> Vec<Frame> {
    let mut out = Vec::new();
    while let [len, rest @ ..] = data && *len > 0 {
        let Some((part, rest)) = rest.split_at_checked(*len as usize) else { break };
        if let [AD_MANUFACTURER, low, high, body @ ..] = part && u16::from_le_bytes([*low, *high]) == COMPANY {
            out.extend(frames(body));
        }
        data = rest;
    }
    out
}
