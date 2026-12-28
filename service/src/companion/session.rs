// SPDX-License-Identifier: GPL-2.0-only AND MIT
//! One connection to one of the user's Apple devices: the handshake, who we are, then questions and answers.
//!
//! A device takes one connection from an identity and closes the older one when a second comes, so there is
//! never more than one to each.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use super::crypto::{self, Ephemeral, Key, TAG};
use super::identity::Identity;
use super::opack::{Value, dict, tlv8, tlv8_get};
use crate::names::{shown, shown_name};
use crate::sock::{self, Stop};
use crate::{Error, Result};

const FRAME_FIRST: u8 = 5;
const FRAME_VERIFY: u8 = 6;
const FRAME_SEALED: u8 = 8;
/// Before we know who it is
const MAX_HANDSHAKE: usize = 64 << 10;
const CONNECT_TIME: Duration = Duration::from_secs(5);
/// The one error of the handshake that another try does not cure: it does not know our keys
const UNKNOWN_TO_IT: u8 = 2;
const ANSWER_TIME: Duration = Duration::from_secs(6);
/// Any value is taken once our ID is known to the device
const ADVERTISED: [u8; 9] = [0xa1, 0x07, 0x2c, 0xb8, 0xbf, 0x1d, 0x98, 0x18, 0xac];

#[derive(Debug)]
pub enum Fault {
    /// It does not know us: another try is of no use
    Refused(String),
    /// `Stop` was called
    Stopped,
    Other(Error),
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Refused(why) => f.write_str(why),
            Fault::Stopped => f.write_str("stopped"),
            Fault::Other(e) => e.fmt(f),
        }
    }
}

impl From<Error> for Fault {
    fn from(e: Error) -> Self {
        Fault::Other(e)
    }
}

impl From<io::Error> for Fault {
    fn from(e: io::Error) -> Self {
        Fault::Other(e.into())
    }
}

/// One direction: its key, and how many messages went that way
struct Way {
    key: Key,
    count: u64,
}

impl Way {
    fn nonce(&self) -> [u8; 12] {
        let mut out = [0; 12];
        out[..8].copy_from_slice(&self.count.to_le_bytes());
        out
    }
}

struct Wire<'a> {
    sock: TcpStream,
    stop: &'a Stop,
    /// What was read and is not a whole frame yet
    held: Vec<u8>,
}

impl Drop for Wire<'_> {
    fn drop(&mut self) {
        // `Stop` has a second handle to the socket: without this the connection would stay, and the device
        // would not see us go
        self.stop.forget();
        let _ = self.sock.shutdown(std::net::Shutdown::Both);
    }
}

impl Wire<'_> {
    fn send(&mut self, kind: u8, body: &[u8]) -> Result<(), Fault> {
        let mut out = header(kind, body.len()).to_vec();
        out.extend_from_slice(body);
        self.sock.write_all(&out).map_err(|e| self.why(e))
    }

    fn why(&self, e: io::Error) -> Fault {
        if self.stop.is_set() { Fault::Stopped } else { e.into() }
    }

    fn receive(&mut self, until: Instant, most: usize) -> Result<(u8, Vec<u8>), Fault> {
        let late = || io::Error::new(io::ErrorKind::TimedOut, "no answer in time").into();
        loop {
            // Also where it keeps us busy with other things
            if Instant::now() >= until {
                return Err(late());
            }
            if let [kind, a, b, c, ..] = self.held[..] {
                let len = u32::from_be_bytes([0, a, b, c]) as usize;
                if len > most {
                    return Err(Error::bad("a message that is too long").into());
                }
                if self.held.len() >= 4 + len {
                    let rest = self.held.split_off(4 + len);
                    let mut body = std::mem::replace(&mut self.held, rest);
                    body.drain(..4);
                    return Ok((kind, body));
                }
            }
            let left = until.saturating_duration_since(Instant::now());
            if !sock::readable(&self.sock, Some(left), &|| self.stop.is_set()).map_err(|e| self.why(e))? {
                return Err(if self.stop.is_set() { Fault::Stopped } else { late() });
            }
            let mut piece = [0; 16 << 10];
            match self.sock.read(&mut piece) {
                Ok(0) => return Err(self.why(io::Error::new(io::ErrorKind::ConnectionReset, "the other device ended the connection"))),
                Ok(n) => self.held.extend_from_slice(&piece[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(self.why(e)),
            }
        }
    }
}

fn header(kind: u8, len: usize) -> [u8; 4] {
    let [_, a, b, c] = (len as u32).to_be_bytes();
    [kind, a, b, c]
}

fn named(what: &[u8; 8]) -> [u8; 12] {
    let mut out = [0; 12];
    out[4..].copy_from_slice(what);
    out
}

pub struct Session<'a> {
    wire: Wire<'a>,
    ours: Way,
    theirs: Way,
    question: u64,
    /// When it last answered
    pub answered: Instant,
    /// The name it gives itself
    pub peer_name: Option<String>,
}

impl<'a> Session<'a> {
    pub fn open(to: SocketAddr, me: &Identity, name: &str, stop: &'a Stop) -> Result<Session<'a>, Fault> {
        let sock = sock::connect(to, CONNECT_TIME, stop).map_err(|e| if stop.is_set() { Fault::Stopped } else { e.into() })?;
        sock.set_write_timeout(Some(CONNECT_TIME))?;
        let mut wire = Wire { sock, stop, held: Vec::new() };
        let secret = verify(&mut wire, &me.seed)?;
        let way = |info: &[u8]| Way { key: crypto::derive(&secret, b"", info), count: 0 };
        let mut session = Session {
            wire, ours: way(b"ClientEncrypt-main"), theirs: way(b"ServerEncrypt-main"), question: 0, answered: Instant::now(), peer_name: None,
        };
        // Who we are comes first: without it every request for the clipboard is refused
        session.ask("_systemInfo", dict([
            ("_bf", 0.into()), ("_cf", 512.into()), ("_clFl", 128.into()), ("_i", me.device_id().as_str().into()),
            ("_idsID", me.ids_id.as_str().into()), ("_pubID", "".into()), ("_sf", 256.into()), ("_sv", "715.2".into()),
            ("model", "MacBookAir6,2".into()), ("name", name.into()),
        ]))?;
        Ok(session)
    }

    fn ask(&mut self, what: &str, content: Value) -> Result<u64, Fault> {
        self.question += 1;
        let body = dict([("_i", what.into()), ("_t", 2.into()), ("_x", self.question.into()), ("_c", content)]).encode();
        let sealed = crypto::seal(&self.ours.key, self.ours.nonce(), &header(FRAME_SEALED, body.len() + TAG), &body);
        self.ours.count += 1;
        self.wire.send(FRAME_SEALED, &sealed)?;
        Ok(self.question)
    }

    /// Ask, and wait for the answer to this question. Whatever else it says meanwhile is no answer.
    pub fn request(&mut self, what: &str, content: Value) -> Result<Value, Fault> {
        let question = self.ask(what, content)?;
        let until = Instant::now() + ANSWER_TIME;
        loop {
            let (kind, body) = self.wire.receive(until, usize::MAX)?;
            if body.is_empty() {
                continue;
            }
            let plain = crypto::open(&self.theirs.key, self.theirs.nonce(), &header(kind, body.len()), body)?;
            self.theirs.count += 1;
            let Ok(message) = Value::decode(&plain) else { continue };
            let number = |key| message.get(key).and_then(Value::int);
            if number("_t") == Some(3) && number("_x") == Some(question) {
                if let Some(why) = message.get("_em") {
                    let code = number("_ec").map(|c| format!(" ({c})")).unwrap_or_default();
                    return Err(Error::bad(format!("{what}: {}{code}", shown(why.str().unwrap_or_default(), "refused", 200))).into());
                }
                self.answered = Instant::now();
                return Ok(message);
            }
            if let Some(name) = message.get("_c").and_then(|c| c.get("name")?.str()).map(shown_name).filter(|n| !n.is_empty()) {
                self.peer_name = Some(name);
            }
        }
    }

    /// What is on its clipboard, as the archive it comes in; none if there is nothing for us
    pub fn clipboard(&mut self) -> Result<Option<Vec<u8>>, Fault> {
        let answer = self.request("com.apple.handoff.payload-request", dict([
            ("rAdvPayload", ADVERTISED[..].into()), ("rClientCommand", "pbpaste2".into()), ("rIdentifier", "".into()),
        ]))?;
        Ok(answer.get("_c").and_then(|c| c.get("rActPayload")?.data()).filter(|d| !d.is_empty()).map(<[u8]>::to_vec))
    }
}

/// The handshake, which gives the secret of the connection. The other device learns that we hold the keys of the
/// account. We do not learn that about it: its signature is there, but the key to check it with is not in the
/// identity files.
fn verify(wire: &mut Wire, seed: &[u8]) -> Result<Vec<u8>, Fault> {
    let until = Instant::now() + 2 * CONNECT_TIME;
    let pairing = |tlv: &[u8]| dict([("_pd", tlv.into())]).encode();
    let answer = |wire: &mut Wire| -> Result<Vec<u8>, Fault> {
        let (_, body) = wire.receive(until, MAX_HANDSHAKE)?;
        Ok(Value::decode(&body)?.get("_pd").and_then(Value::data).unwrap_or_default().to_vec())
    };
    let mine = Ephemeral::new()?;
    let public = mine.public.clone();
    // 0x19 says that we have the keys of the account: no other identifier is asked for then
    wire.send(FRAME_FIRST, &pairing(&tlv8(&[(0x03, &public), (0x06, &[1]), (0x19, &[1])])))?;
    let second = answer(wire)?;
    refusal(&second)?;
    let (Some(theirs), Some(proof)) = (tlv8_get(&second, 0x03), tlv8_get(&second, 0x05)) else {
        return Err(Error::bad("the other device does not take part in the handshake").into());
    };
    let secret = mine.agree(&theirs)?;
    let key = crypto::derive(&secret, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info");
    if tlv8_get(&crypto::open(&key, named(b"PV-Msg02"), b"", proof)?, 0x0a).is_none() {
        return Err(Error::bad("the other device did not sign").into());
    }
    let signature = crypto::sign(seed, &[&public[..], &theirs].concat())?;
    let sealed = crypto::seal(&key, named(b"PV-Msg03"), b"", &tlv8(&[(0x0a, &signature)]));
    wire.send(FRAME_VERIFY, &pairing(&tlv8(&[(0x06, &[3]), (0x05, &sealed)])))?;
    let last = answer(wire)?;
    refusal(&last)?;
    if !tlv8_get(&last, 0x06).is_some_and(|state| state.contains(&4)) {
        return Err(Error::bad("the other device broke off the handshake").into());
    }
    Ok(secret)
}

/// Busy, or asked too often, are no reason never to try again
fn refusal(tlv: &[u8]) -> Result<(), Fault> {
    match tlv8_get(tlv, 0x07).map(|code| code.first().copied().unwrap_or(0)) {
        None => Ok(()),
        Some(UNKNOWN_TO_IT) => Err(Fault::Refused("the other device does not know this identity".into())),
        Some(code) => Err(Error::bad(format!("the other device refused the handshake ({code})")).into()),
    }
}
