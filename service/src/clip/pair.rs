// SPDX-License-Identifier: GPL-2.0-only
//! Shared clipboard: who may take part.
//!
//! Every device makes itself a certificate once. Two devices are paired when each has the other's: all later
//! connections are TLS with both certificates pinned, so nobody else can read the clipboard, set it, or take
//! the place of a paired device.
//!
//! Pairing works like Bluetooth's numeric comparison. The joining device commits to a random number before it
//! sees the other's, then both show six digits made from both certificates and both numbers. Somebody in the
//! middle, who has to pass on certificates of their own, gets the same digits on both screens in one of a
//! million tries, and each try is one that both users look at.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use indexmap::IndexMap;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use serde_json::{Map, Value, json};

use super::{now, private_dir, replace_private};
use crate::names::shown;
use crate::tls::provider;
use crate::util::{Lock, base64, sha256, sha256_hex, token_hex, unbase64, unix_time};
use crate::{Error, Result};

const DAY: Duration = Duration::from_secs(86_400);
/// Each user has this long to compare the digits
const ANSWER: f64 = 120.0;
/// From the first question of a device to its second one: nobody has to do anything for that
const SECOND: f64 = 5.0;
/// For each opening of the window: from one address, and in all
const TRIES: (u32, u32) = (10, 30);

/// The name of a device, as it says itself
pub fn clean_name(name: &str) -> String {
    shown(name, "Unnamed device", 63)
}

/// Only one program of ours changes what is in this folder at a time.
fn claim(folder: &Path) -> io::Result<File> {
    let lock = File::open(folder)?;
    // SAFETY: a plain system call on a descriptor that is open; closing it lets go of the lock
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } < 0 { Err(io::Error::last_os_error()) } else { Ok(lock) }
}

// ------------------------------------------------------------------------------------------- certificates

/// The next value of a certificate: its kind, what is in it, all of it, and what follows
pub(crate) fn der(input: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let (&[kind, short], rest) = input.split_first_chunk()?;
    let (size, rest) = match short {
        0..=0x7f => (short.into(), rest),
        0x81..=0x84 => {
            let (long, rest) = rest.split_at_checked((short & 0x7f).into())?;
            (long.iter().fold(0, |n, b| n << 8 | usize::from(*b)), rest)
        }
        _ => return None,
    };
    let (inside, after) = rest.split_at_checked(size)?;
    Some((kind, inside, &input[..input.len() - after.len()], after))
}

/// The key a certificate is for: what it is for, the bits, and all of it
struct PublicKey<'a> {
    algorithm: &'a [u8],
    bits: &'a [u8],
    whole: &'a [u8],
}

/// Found here, as the usual parser refuses certificates of the first version, and the openssl of a Mac makes
/// such ones. Nothing else in a certificate matters: it is pinned.
fn public_key(cert: &[u8]) -> Option<PublicKey<'_>> {
    const SEQUENCE: u8 = 0x30;
    let part = |input, wanted| der(input).filter(|(kind, ..)| *kind == wanted).map(|(_, inside, whole, after)| (inside, whole, after));
    let (all, _, b"") = part(cert, SEQUENCE)? else { return None };
    let (mut at, _, after) = part(all, SEQUENCE)?;
    let (_, _, after) = part(after, SEQUENCE)?; // how it is signed, and the signature
    let (_, _, b"") = part(after, 3)? else { return None };
    if let Some((_, _, after)) = part(at, 0xa0) {
        at = after; // the version, which the first one does not have
    }
    // Number, how it is signed, by whom, from when to when, for whom
    for kind in [2, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE] {
        at = part(at, kind)?.2;
    }
    let (key, whole, _) = part(at, SEQUENCE)?;
    let (algorithm, _, bits) = part(key, SEQUENCE)?;
    let (bits, _, b"") = part(bits, 3)? else { return None };
    Some(PublicKey { algorithm, bits: bits.strip_prefix(b"\0")?, whole })
}

pub fn to_pem(cert: &[u8]) -> String {
    let text = base64(cert);
    let lines: Vec<_> = text.as_bytes().chunks(64).map(String::from_utf8_lossy).collect();
    format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"))
}

/// One certificate that can be used, and nothing else
pub fn check_cert(pem: &str) -> Result<Vec<u8>> {
    let read = || {
        let text = pem.trim_ascii().strip_prefix("-----BEGIN CERTIFICATE-----")?.strip_suffix("-----END CERTIFICATE-----")?;
        let cert = unbase64(text).filter(|_| pem.len() <= 8192)?;
        let known = provider().signature_verification_algorithms;
        let key = public_key(&cert)?;
        known.all.iter().any(|a| *a.public_key_alg_id() == *key.algorithm).then_some(cert)
    };
    read().ok_or_else(|| Error::bad("that is not a certificate"))
}

/// This device's certificate and key
pub struct Identity {
    pub cert: Vec<u8>,
    /// The fingerprint of the certificate: what others know this device by
    pub id: String,
    shown: Arc<CertifiedKey>,
}

impl Identity {
    /// The one in this folder, or a new one if there is none. One that is there but cannot be used is an
    /// error: with another one no paired device would know this one any more.
    pub fn load(folder: &Path) -> Result<Identity> {
        private_dir(folder)?;
        let _lock = claim(folder)?;
        let (cert, key) = (folder.join("cert.pem"), folder.join("key.pem"));
        let there = |path: &Path| path.try_exists();
        if !there(&cert)? || !there(&key)? {
            Self::make(&cert, &key)?;
        }
        Self::read(&cert, &key).map_err(|e| Error::bad(format!("{} cannot be used: {e}", cert.display())))
    }

    fn read(cert: &Path, key: &Path) -> Result<Identity> {
        let bad = |e: &dyn std::fmt::Display| Error::bad(e.to_string());
        let cert = check_cert(&fs::read_to_string(cert)?)?;
        let key = PrivateKeyDer::from_pem_slice(&fs::read(key)?).map_err(|e| bad(&e))?;
        let signer = ring::sign::any_supported_type(&key).map_err(|e| bad(&e))?;
        let own = signer.public_key().ok_or_else(|| Error::bad("the key is of no use"))?;
        if public_key(&cert).is_none_or(|k| *k.whole != *own) {
            return Err(Error::bad("the key is that of another one"));
        }
        let shown = Arc::new(CertifiedKey::new(vec![CertificateDer::from(cert.clone())], signer));
        Ok(Identity { id: sha256_hex(&cert), cert, shown })
    }

    /// As `openssl req -x509` makes it, which did it before
    fn make(cert_path: &Path, key_path: &Path) -> Result<()> {
        let bad = |e: rcgen::Error| Error::bad(format!("no certificate could be made: {e}"));
        let mut p = CertificateParams::new(Vec::new()).map_err(bad)?;
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, "aurora-clip");
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.use_authority_key_identifier_extension = true;
        // From yesterday on: another device's clock may be behind ours
        p.not_before = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(unix_time() as u64) - DAY;
        p.not_after = p.not_before + 7300 * DAY;
        let key = KeyPair::generate().map_err(bad)?;
        let cert = p.self_signed(&key).map_err(bad)?;
        // The key first: a certificate that is there has its key
        let _ = fs::remove_file(cert_path);
        replace_private(key_path, key.serialize_pem().as_bytes())?;
        replace_private(cert_path, to_pem(cert.der()).as_bytes())
    }

    /// As one of the others, who calls
    #[cfg(test)]
    pub fn client_config(&self) -> Arc<rustls::ClientConfig> {
        let config = rustls::ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().unwrap()
            .dangerous().with_custom_certificate_verifier(Arc::new(crate::tls::AnyCert))
            .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(self.shown.clone())));
        Arc::new(config)
    }

    /// For the server. A caller may come without a certificate, which is good for pairing only. One with a
    /// certificate has its key as well; whether it is one of ours is to be looked up.
    pub fn server_config(&self) -> Result<Arc<ServerConfig>> {
        let bad = |e| Error::bad(format!("TLS: {e}"));
        let mut config = ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().map_err(bad)?
            .with_client_cert_verifier(Arc::new(AnyCaller(provider()))).with_cert_resolver(Arc::new(Own(self.shown.clone())));
        // Each connection says anew who it is
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Arc::new(config))
    }
}

#[derive(Debug)]
struct Own(Arc<CertifiedKey>);

impl ResolvesServerCert for Own {
    fn resolve(&self, _: ClientHello) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[derive(Debug)]
struct AnyCaller(Arc<CryptoProvider>);

impl AnyCaller {
    fn verify(&self, message: &[u8], cert: &[u8], signed: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        let key = public_key(cert).ok_or(CertificateError::BadEncoding)?;
        let known = self.0.signature_verification_algorithms.mapping;
        let mut fitting = known.iter().filter(|(scheme, _)| *scheme == signed.scheme).flat_map(|(_, all)| *all)
            .filter(|a| *a.public_key_alg_id() == *key.algorithm);
        if fitting.any(|a| a.verify_signature(key.bits, message, signed.signature()).is_ok()) {
            Ok(HandshakeSignatureValid::assertion())
        } else {
            Err(CertificateError::BadSignature.into())
        }
    }
}

impl ClientCertVerifier for AnyCaller {
    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(&self, cert: &CertificateDer, _: &[CertificateDer], _: UnixTime) -> Result<ClientCertVerified, rustls::Error> {
        public_key(cert).map(|_| ClientCertVerified::assertion()).ok_or(CertificateError::BadEncoding.into())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer, signed: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify(message, cert, signed)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer, signed: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify(message, cert, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

// ------------------------------------------------------------------------------------- the paired devices

/// A paired device
#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    /// The fingerprint of its certificate
    pub id: String,
    pub name: String,
    /// "mac", "linux"
    pub kind: String,
    /// It is here now: only `Share::devices` knows that
    pub online: bool,
}

/// What a file was when we read it
type Stamp = (u64, i64, i64, u64);

#[derive(Default)]
struct Known {
    stamp: Option<Stamp>,
    /// With all that is said of them, also what we do not know
    all: IndexMap<String, Map<String, Value>>,
}

/// The paired devices, in a file. Other programs of ours may change it too (one pairs, another shares), so it
/// is read again whenever it is not the one we know.
pub struct Devices {
    path: PathBuf,
    known: Mutex<Known>,
}

impl Devices {
    pub fn new(path: &Path) -> Devices {
        Devices { path: path.into(), known: Mutex::default() }
    }

    /// Have what is in the file. If it cannot be read, what was in it before still counts.
    fn load(&self, known: &mut Known) -> Result<()> {
        let about = match self.path.metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                *known = Known::default();
                return Ok(());
            }
            other => other?,
        };
        let stamp = Some((about.ino(), about.mtime(), about.mtime_nsec(), about.size()));
        if stamp != known.stamp {
            let list: Vec<Value> = serde_json::from_slice(&fs::read(&self.path)?).map_err(|e| Error::bad(e.to_string()))?;
            let set = |d: &Map<String, Value>, key| d.get(key).and_then(Value::as_str).filter(|v| !v.is_empty()).map(str::to_string);
            let device = |d| if let Value::Object(d) = d { Some((set(&d, "id")?, set(&d, "cert").map(|_| d)?)) } else { None };
            *known = Known { stamp, all: list.into_iter().filter_map(device).collect() };
        }
        Ok(())
    }

    fn look<T>(&self, look: impl FnOnce(&Known) -> T) -> T {
        let known = &mut *self.known.hold();
        if let Err(e) = self.load(known) {
            log::warn!("{} cannot be read: {e}", self.path.display());
        }
        look(known)
    }

    /// `change` says whether it has changed anything. A file that cannot be read is never written over.
    fn change(&self, change: impl FnOnce(&mut Known) -> bool) -> Result<bool> {
        let known = &mut *self.known.hold();
        let folder = self.path.parent().unwrap_or(Path::new("."));
        private_dir(folder)?;
        let _lock = claim(folder)?;
        self.load(known).map_err(|e| Error::bad(format!("{} cannot be read: {e}", self.path.display())))?;
        if !change(known) {
            return Ok(false);
        }
        known.stamp = None; // read it again, also if this goes wrong
        let text = format!("{:#}", Value::Array(known.all.values().cloned().map(Value::Object).collect()));
        replace_private(&self.path, text.as_bytes()).map(|()| true)
    }

    pub fn all(&self) -> Vec<Device> {
        self.look(|known| known.all.iter().map(|(id, d)| device(id, d)).collect())
    }

    pub fn get(&self, id: &str) -> Option<Device> {
        self.look(|known| known.all.get(id).map(|d| device(id, d)))
    }

    pub fn is_empty(&self) -> bool {
        self.look(|known| known.all.is_empty())
    }

    pub fn add(&self, cert: &[u8], name: &str, kind: &str) -> Result<Device> {
        let id = sha256_hex(cert);
        let values = [("id", id.clone().into()), ("name", name.into()), ("kind", kind.into()), ("cert", to_pem(cert).into()),
                      ("added", (unix_time() as i64).into())];
        let new: Map<String, Value> = values.map(|(key, value)| (key.into(), value)).into_iter().collect();
        let added = device(&id, &new);
        self.change(|known| {
            known.all.insert(id, new);
            true
        })?;
        Ok(added)
    }

    /// False if it was not there
    pub fn remove(&self, id: &str) -> Result<bool> {
        self.change(|known| known.all.shift_remove(id).is_some())
    }
}

fn device(id: &str, d: &Map<String, Value>) -> Device {
    let text = |key| d.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
    Device { id: id.into(), name: text("name"), kind: text("kind"), online: false }
}

// ------------------------------------------------------------------------------------------------ pairing

pub fn commitment(nonce: &str) -> String {
    sha256_hex(format!("aurora-clip-pair\0{nonce}").as_bytes())
}

/// The six digits both sides show
pub fn code_for(join_id: &str, host_id: &str, join_nonce: &str, host_nonce: &str) -> String {
    let digest = sha256(format!("aurora-clip-code\0{join_id}\0{host_id}\0{join_nonce}\0{host_nonce}\0").as_bytes());
    let number = digest.iter().take(8).fold(0u64, |n, b| n << 8 | u64::from(*b));
    format!("{:06}", number % 1_000_000)
}

/// For the user
pub enum News {
    /// Show these digits, and call `answer`
    Asked { name: String, kind: String, digits: String },
    /// The digits are out of date, or the window is closed. With a device: it is paired. Without one: why not;
    /// empty if the user closed the window.
    Ended { device: Option<Device>, why: String },
}

/// A device that wants to be paired
struct Attempt {
    session: String,
    nonce: String,
    cert: Vec<u8>,
    commit: String,
    name: String,
    kind: String,
    remote: String,
    /// Set once it has shown its number: the user is asked
    digits: Option<String>,
    /// What the user says
    same: Option<bool>,
    until: f64,
}

#[derive(Default)]
struct Window {
    /// None: closed
    until: Option<f64>,
    tries: HashMap<String, u32>,
    now: Option<Attempt>,
    /// The one our user has refused: it is still to hear that
    refused: String,
}

/// The side that is asked. It answers only while its user has the pairing window open, one device at a time.
pub struct PairHost {
    me: Arc<Identity>,
    name: Box<dyn Fn() -> String + Send + Sync>,
    known: Arc<Devices>,
    tell: Box<dyn Fn(News) + Send + Sync>,
    window: Mutex<Window>,
    changed: Condvar,
}

fn over() -> Error {
    Error::bad("that pairing is over")
}

fn text<'a>(msg: &'a Value, key: &str) -> &'a str {
    msg.get(key).and_then(Value::as_str).unwrap_or_default()
}

impl PairHost {
    /// `name` is that of this device. `tell` is called from many threads.
    pub fn new(me: Arc<Identity>, name: impl Fn() -> String + Send + Sync + 'static, known: Arc<Devices>,
               tell: impl Fn(News) + Send + Sync + 'static) -> PairHost {
        PairHost { me, name: Box::new(name), known, tell: Box::new(tell), window: Mutex::default(), changed: Condvar::new() }
    }

    fn ended(&self, why: &str) {
        (self.tell)(News::Ended { device: None, why: why.into() });
    }

    pub fn is_open(&self) -> bool {
        self.window.hold().until.is_some()
    }

    pub fn open(&self, time: Duration) {
        let mut window = self.window.hold();
        window.until = Some(now() + time.as_secs_f64());
        window.tries.clear();
    }

    /// The user does not want it any more.
    pub fn close(&self) {
        let was = std::mem::take(&mut *self.window.hold());
        self.changed.notify_all();
        if was.until.is_some() {
            self.ended("");
        }
    }

    /// The user has compared the digits. False if there is nothing to answer.
    pub fn answer(&self, same: bool) -> bool {
        {
            let mut window = self.window.hold();
            match &mut window.now {
                Some(now) if now.digits.is_some() && now.same.is_none() => now.same = Some(same),
                _ => return false,
            }
            if !same {
                window.refused = window.now.take().map(|now| now.session).unwrap_or_default();
            }
        }
        self.changed.notify_all();
        if !same {
            self.ended("Not paired");
        }
        true
    }

    /// To be called now and then: ends what has taken too long.
    pub fn tick(&self) {
        let mut window = self.window.hold();
        let late = window.now.take_if(|a| now() > a.until).is_some_and(|a| a.digits.is_some());
        // While a user compares digits it stays open
        let closed = window.now.is_none() && window.until.take_if(|until| now() > *until).is_some();
        drop(window);
        if late || closed {
            self.changed.notify_all();
            self.ended(if late { "Nobody answered in time" } else { "The time for pairing is over" });
        }
    }

    /// One of the joining device's three requests. The last one waits for the user here; `gone` tells
    /// whether the device has hung up meanwhile.
    pub fn handle(&self, step: &str, msg: &Value, remote: &str, gone: &mut dyn FnMut() -> bool) -> Result<Value> {
        match step {
            "1" => self.first(msg, remote),
            "2" => self.second(msg),
            "3" => self.third(msg, gone),
            _ => Err(Error::bad("unknown step")),
        }
    }

    fn first(&self, msg: &Value, remote: &str) -> Result<Value> {
        let cert = check_cert(text(msg, "cert"))?;
        let commit = text(msg, "commit");
        if commit.len() != 64 || cert == self.me.cert {
            return Err(Error::bad("bad request"));
        }
        let mut window = self.window.hold();
        if window.until.is_none_or(|until| now() > until) {
            return Err(Error::bad("open “Pair a Mac” on the other device first"));
        }
        // One that did not go on with it must not keep the others out
        if window.now.as_ref().is_some_and(|a| now() < a.until && (a.digits.is_some() || a.remote != remote)) {
            return Err(Error::bad("the other device is busy pairing"));
        }
        let many = || Err(Error::bad("too many attempts: open the pairing window again"));
        if window.tries.get(remote).is_some_and(|n| *n >= TRIES.0) {
            return many();
        }
        if window.tries.values().sum::<u32>() >= TRIES.1 {
            *window = Window::default();
            drop(window);
            self.ended("Too many attempts to pair. Try again.");
            return many();
        }
        *window.tries.entry(remote.into()).or_default() += 1;
        let kind = shown(text(msg, "kind"), "linux", 16);
        let new = Attempt {
            session: token_hex(16), nonce: token_hex(16), cert, commit: commit.into(), name: clean_name(text(msg, "name")), kind,
            remote: remote.into(), digits: None, same: None, until: now() + SECOND,
        };
        let answer = json!({"session": new.session, "nonce": new.nonce, "cert": to_pem(&self.me.cert), "name": (self.name)(), "kind": "linux"});
        window.now = Some(new);
        Ok(answer)
    }

    fn second(&self, msg: &Value) -> Result<Value> {
        let (session, nonce) = (text(msg, "session"), text(msg, "nonce"));
        let mut window = self.window.hold();
        let now = window.now.as_mut().filter(|a| a.session == session && a.digits.is_none()).ok_or_else(over)?;
        if nonce.len() != 32 || commitment(nonce) != now.commit {
            window.now = None; // one try only
            return Err(over());
        }
        let digits = code_for(&sha256_hex(&now.cert), &self.me.id, nonce, &now.nonce);
        now.digits = Some(digits.clone());
        now.until = super::now() + ANSWER;
        let news = News::Asked { name: now.name.clone(), kind: now.kind.clone(), digits };
        drop(window);
        (self.tell)(news);
        Ok(json!({}))
    }

    fn third(&self, msg: &Value, gone: &mut dyn FnMut() -> bool) -> Result<Value> {
        let session = text(msg, "session");
        let no = || Ok(json!({"ok": false}));
        let mut window = self.window.hold();
        loop {
            if !session.is_empty() && window.refused == session {
                window.refused.clear();
                return no();
            }
            let now = window.now.as_ref().filter(|a| a.session == session && a.digits.is_some()).ok_or_else(over)?;
            let why = if msg.get("ok") != Some(&Value::Bool(true)) {
                "The other device said no"
            } else if gone() {
                "The other device went away"
            } else if now.same == Some(true) {
                break;
            } else {
                window = self.changed.wait_timeout(window, Duration::from_secs(1)).unwrap_or_else(PoisonError::into_inner).0;
                continue;
            };
            window.now = None;
            drop(window);
            self.ended(why);
            return no();
        }
        let Some(now) = std::mem::take(&mut *window).now else { return Err(over()) };
        drop(window);
        match self.known.add(&now.cert, &now.name, &now.kind) {
            Ok(device) => {
                (self.tell)(News::Ended { device: Some(device), why: String::new() });
                Ok(json!({"ok": true}))
            }
            Err(e) => {
                self.ended(&format!("Not paired: {e}"));
                Err(Error::bad("the other device could not store it"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::Cert;
    use crate::clip::wait_for;
    use crate::sock::Stop;
    use crate::tls::Tls;
    use crate::util::TempDir;
    use std::net::TcpListener;
    use std::process::Command;
    use std::sync::mpsc::{Receiver, channel};
    use std::thread;

    fn mode(path: &Path) -> u32 {
        path.metadata().unwrap().mode() & 0o777
    }

    fn openssl(args: &[&str]) -> bool {
        Command::new("openssl").args(args).output().is_ok_and(|o| o.status.success())
    }

    /// Made as the Python version and the helper of a Mac make it: the third version, and the first
    fn by_openssl(folder: &Path, first: bool) -> bool {
        let (cert, key) = (folder.join("cert.pem"), folder.join("key.pem"));
        openssl(&["req", if first { "-x509v1" } else { "-x509" }, "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "7300",
                  "-subj", "/CN=aurora-clip", "-keyout", key.to_str().unwrap(), "-out", cert.to_str().unwrap()])
    }

    #[test]
    fn an_identity() {
        let dir = TempDir::new();
        let folder = dir.path().join("a/paired");
        let me = Identity::load(&folder).unwrap();
        assert_eq!((mode(&folder), mode(&folder.join("key.pem")), mode(&folder.join("cert.pem"))), (0o700, 0o600, 0o600));
        assert_eq!(Identity::load(&folder).unwrap().id, me.id);
        assert_eq!(check_cert(&to_pem(&me.cert)).unwrap(), me.cert);
        // What cannot be used is not replaced
        for (name, text) in [("cert.pem", "nothing"), ("key.pem", "nothing")] {
            let old = fs::read(folder.join(name)).unwrap();
            fs::write(folder.join(name), text).unwrap();
            assert!(Identity::load(&folder).is_err());
            assert_eq!(fs::read(folder.join(name)).unwrap(), text.as_bytes());
            fs::write(folder.join(name), old).unwrap();
        }
        assert_eq!(Identity::load(&folder).unwrap().id, me.id);
        let other = dir.path().join("b");
        Identity::load(&other).unwrap();
        fs::copy(other.join("key.pem"), folder.join("key.pem")).unwrap();
        assert!(Identity::load(&folder).is_err(), "the key of another one");
    }

    #[test]
    fn made_by_openssl() {
        let dir = TempDir::new();
        for first in [false, true] {
            if !by_openssl(dir.path(), first) {
                eprintln!("no openssl here: not tested");
                return;
            }
            let me = Identity::load(dir.path()).unwrap();
            assert_eq!(fs::read_to_string(dir.path().join("cert.pem")).unwrap(), to_pem(&me.cert));
            assert_eq!(me.cert.windows(5).any(|w| w == [0xa0, 3, 2, 1, 2]), !first, "the version");
            who_calls(&me);
        }
    }

    #[test]
    fn no_certificates() {
        let good = to_pem(&Identity::load(TempDir::new().path()).unwrap().cert);
        let cut = |n| to_pem(&check_cert(&good).unwrap()[..n]);
        for bad in ["", "x", &good[1..], &good.replace("CERTIFICATE", "PRIVATE KEY"), &format!("{good}{good}"), &good.replace('M', "*"),
                    &cut(100), &cut(300), &to_pem(b""), &to_pem(b"\x30\x84\xff\xff\xff\xff"), &" ".repeat(9000)] {
            assert!(check_cert(bad).is_err(), "{bad}");
        }
        assert!(check_cert(&good.replace('\n', "\r\n")).is_ok());
        // Whatever is broken in one, nothing worse than an error comes of it
        let cert = check_cert(&good).unwrap();
        for i in 0..cert.len() {
            for new in [0, 1, 0x7f, 0x80, 0x84, 0xff] {
                let mut broken = cert.clone();
                broken[i] = new;
                public_key(&broken);
                public_key(&broken[..i]);
            }
        }
    }

    /// Connections to a server with this certificate, with and without one of the caller's own
    fn who_calls(me: &Identity) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let config = me.server_config().unwrap();
        let server = thread::spawn(move || {
            let mut seen = Vec::new();
            for sock in listener.incoming().take(5) {
                let tls = Tls::accept(sock.unwrap(), config.clone(), Arc::default(), Duration::from_secs(5));
                seen.push(tls.map(|t| t.peer_certificate().map(|c| c.to_vec())).map_err(|_| ()));
            }
            seen
        });
        let build = |versions: &[&'static rustls::SupportedProtocolVersion]| rustls::ClientConfig::builder_with_provider(provider()).with_protocol_versions(versions).unwrap()
            .dangerous().with_custom_certificate_verifier(Arc::new(crate::tls::AnyCert));
        let caller = Identity::load(TempDir::new().path()).unwrap();
        let borrowed = {
            let key = ring::sign::any_supported_type(&Cert::make("x").unwrap().key).unwrap();
            Arc::new(CertifiedKey::new(caller.shown.cert.clone(), key))
        };
        #[derive(Debug)]
        struct Mine(Arc<CertifiedKey>);
        impl rustls::client::ResolvesClientCert for Mine {
            fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
                Some(self.0.clone())
            }
            fn has_certs(&self) -> bool {
                true
            }
        }
        let connect = |config: rustls::ClientConfig| {
            let mut tls = Tls::connect(addr, Arc::new(config), Arc::new(Stop::default()), Duration::from_secs(5))?;
            tls.read(&mut Vec::new(), Some(Duration::from_secs(5)));
            Ok::<_, io::Error>(())
        };
        let (new, old) = (&[&rustls::version::TLS13], &[&rustls::version::TLS12]);
        connect(build(new).with_no_client_auth()).unwrap();
        connect(build(new).with_client_cert_resolver(Arc::new(Mine(me.shown.clone())))).unwrap();
        connect(build(old).with_client_cert_resolver(Arc::new(Mine(caller.shown.clone())))).unwrap();
        let _ = connect(build(new).with_client_cert_resolver(Arc::new(Mine(borrowed.clone()))));
        let _ = connect(build(old).with_client_cert_resolver(Arc::new(Mine(borrowed))));
        let seen = server.join().unwrap();
        assert!(seen == [Ok(None), Ok(Some(me.cert.clone())), Ok(Some(caller.cert)), Err(()), Err(())],
                "nobody can use the certificate of another one: {:?}", seen.iter().map(|s| s.as_ref().map(Option::is_some)).collect::<Vec<_>>());
    }

    #[test]
    fn devices() {
        let dir = TempDir::new();
        let path = dir.path().join("paired/devices.json");
        let (a, b) = (Devices::new(&path), Devices::new(&path));
        assert!(a.is_empty() && !a.remove("x").unwrap());
        let mac = a.add(b"cert 1", "Mac 🍏", "mac").unwrap();
        assert_eq!((mode(&path), b.all()), (0o600, vec![mac.clone()]));
        let second = b.add(b"cert 2", "PC", "linux").unwrap();
        assert_eq!(a.all(), [mac.clone(), second.clone()]);
        // What others have written there stays
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("[\n  {\n    \"id\""));
        fs::write(&path, text.replace("\"kind\": \"linux\"", "\"kind\": \"linux\", \"addr\": [\"192.0.2.1\", 8774], \"met\": true")
            .replacen('[', "[ 5, {\"id\": \"no cert\"},", 1)).unwrap();
        assert!(a.remove(&mac.id).unwrap() && a.get(&mac.id).is_none() && b.get(&mac.id).is_none());
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"met\": true") && text.contains("8774") && !text.contains("no cert"));
        // One that cannot be read is not an empty one
        fs::write(&path, &text[..text.len() / 2]).unwrap();
        assert_eq!(a.all(), [second]);
        assert!(a.add(b"cert 3", "x", "y").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap().len(), text.len() / 2);
        fs::remove_file(&path).unwrap();
        assert!(a.is_empty());
    }

    /// A window, and what its user is told
    struct Desk {
        host: Arc<PairHost>,
        news: Receiver<News>,
        dir: TempDir,
    }

    impl Desk {
        fn new() -> Desk {
            let (dir, (tx, news)) = (TempDir::new(), channel());
            let me = Arc::new(Identity::load(dir.path()).unwrap());
            let known = Arc::new(Devices::new(&dir.path().join("devices.json")));
            let tx = Mutex::new(tx);
            let host = PairHost::new(me, || "Desk".into(), known, move |news| { let _ = tx.hold().send(news); });
            host.open(Duration::from_secs(60));
            Desk { host: Arc::new(host), news, dir }
        }

        /// Why it ended
        fn end(&self) -> String {
            match self.news.recv_timeout(Duration::from_secs(5)).unwrap() {
                News::Ended { device, why } => device.map_or(why, |d| format!("paired with {}", d.name)),
                News::Asked { .. } => "asked".into(),
            }
        }

        fn quiet(&self) -> bool {
            self.news.try_recv().is_err()
        }
    }

    /// A device that joins
    struct Joiner {
        host: Arc<PairHost>,
        me: Identity,
        nonce: String,
        remote: &'static str,
        session: String,
    }

    impl Joiner {
        fn new(desk: &Desk, remote: &'static str) -> Joiner {
            let me = Identity::load(TempDir::new().path()).unwrap();
            Joiner { host: desk.host.clone(), me, nonce: token_hex(16), remote, session: String::new() }
        }

        fn say(&self, step: &str, msg: Value) -> Result<Value, String> {
            self.host.handle(step, &msg, self.remote, &mut || false).map_err(|e| e.to_string())
        }

        fn first(&mut self) -> Result<Value, String> {
            let r = self.say("1", json!({"name": "Mac\n", "kind": "mac", "cert": to_pem(&self.me.cert), "commit": commitment(&self.nonce), "port": 0}))?;
            self.session = r["session"].as_str().unwrap().into();
            Ok(r)
        }

        /// The digits it shows
        fn start(&mut self) -> Result<String, String> {
            let r = self.first()?;
            self.say("2", json!({"session": self.session, "nonce": self.nonce}))?;
            let host = check_cert(r["cert"].as_str().unwrap()).unwrap();
            Ok(code_for(&self.me.id, &sha256_hex(&host), &self.nonce, r["nonce"].as_str().unwrap()))
        }

        fn confirm(&self, same: bool) -> Result<Value, String> {
            self.say("3", json!({"session": self.session, "ok": same}))
        }
    }

    const BUSY: &str = "the other device is busy pairing";
    const OVER: &str = "that pairing is over";

    #[test]
    fn paired() {
        let desk = Desk::new();
        let mut mac = Joiner::new(&desk, "192.0.2.1");
        let digits = mac.start().unwrap();
        let News::Asked { name, kind, digits: ours } = desk.news.try_recv().unwrap() else { panic!() };
        assert_eq!((name.as_str(), kind.as_str(), &ours), ("Mac", "mac", &digits));
        assert_eq!(Joiner::new(&desk, "192.0.2.2").start().unwrap_err(), BUSY);
        assert_eq!(mac.say("2", json!({"session": mac.session, "nonce": mac.nonce})).unwrap_err(), OVER, "one number only");
        thread::scope(|s| {
            let waiting = s.spawn(|| mac.confirm(true));
            thread::sleep(Duration::from_millis(100));
            assert!(!waiting.is_finished() && desk.host.answer(true) && !desk.host.answer(true));
            assert_eq!(waiting.join().unwrap().unwrap(), json!({"ok": true}));
        });
        assert_eq!(desk.end(), "paired with Mac");
        assert!(!desk.host.is_open());
        let known = Devices::new(&desk.dir.path().join("devices.json"));
        assert_eq!(known.all(), [Device { id: mac.me.id.clone(), name: "Mac".into(), kind: "mac".into(), online: false }]);
        assert!(mac.first().unwrap_err().starts_with("open “Pair a Mac”"));
        assert!(desk.quiet());
    }

    #[test]
    fn said_no() {
        let desk = Desk::new();
        // Here, before and after the other one has answered
        let mut mac = Joiner::new(&desk, "192.0.2.1");
        for first in [true, false] {
            mac.start().unwrap();
            assert_eq!(desk.end(), "asked");
            thread::scope(|s| {
                let waiting = (!first).then(|| s.spawn(|| mac.confirm(true)));
                thread::sleep(Duration::from_millis(50));
                assert!(desk.host.answer(false));
                assert_eq!(desk.end(), "Not paired");
                assert_eq!(waiting.map_or_else(|| mac.confirm(true), |w| w.join().unwrap()).unwrap(), json!({"ok": false}));
            });
            assert_eq!(mac.confirm(true).unwrap_err(), OVER);
        }
        // There
        mac.start().unwrap();
        assert_eq!(desk.end(), "asked");
        assert_eq!(mac.confirm(false).unwrap(), json!({"ok": false}));
        assert_eq!(desk.end(), "The other device said no");
        // It hangs up while it waits
        mac.start().unwrap();
        assert_eq!(desk.end(), "asked");
        let msg = json!({"session": mac.session, "ok": true});
        assert!(desk.host.answer(true));
        assert_eq!(desk.host.handle("3", &msg, "", &mut || true).unwrap(), json!({"ok": false}));
        assert_eq!(desk.end(), "The other device went away");
        // The window is closed meanwhile
        mac.start().unwrap();
        assert_eq!(desk.end(), "asked");
        thread::scope(|s| {
            let waiting = s.spawn(|| mac.confirm(true));
            thread::sleep(Duration::from_millis(50));
            desk.host.close();
            assert_eq!(waiting.join().unwrap().unwrap_err(), OVER);
        });
        assert_eq!(desk.end(), "");
        desk.host.close();
        assert!(desk.quiet() && Devices::new(&desk.dir.path().join("devices.json")).is_empty());
    }

    #[test]
    fn strangers_do_not_keep_a_mac_out() {
        let desk = Desk::new();
        // One that only says hello holds the place for a moment, and not at all from itself
        let mut stranger = Joiner::new(&desk, "192.0.2.66");
        stranger.first().unwrap();
        stranger.first().unwrap();
        let mut mac = Joiner::new(&desk, "192.0.2.1");
        assert_eq!(mac.start().unwrap_err(), BUSY);
        desk.host.window.hold().now.as_mut().unwrap().until = now() - 0.1;
        mac.start().unwrap();
        assert_eq!(desk.end(), "asked");
        assert!(desk.host.answer(false));
        assert_eq!(desk.end(), "Not paired");
        // A wrong number
        stranger.first().unwrap();
        assert_eq!(stranger.say("2", json!({"session": stranger.session, "nonce": "0".repeat(32)})).unwrap_err(), OVER);
        // Too many from one address: the others can still come
        while stranger.first().is_ok() {}
        assert!(stranger.first().unwrap_err().starts_with("too many attempts"));
        desk.host.window.hold().now = None;
        mac.start().unwrap();
        assert_eq!(desk.end(), "asked");
        assert!(desk.host.answer(false));
        assert_eq!(desk.end(), "Not paired");
        // Too many in all: the user is told
        for remote in ["192.0.2.2", "192.0.2.3", "192.0.2.4"] {
            let mut one = Joiner::new(&desk, remote);
            while one.first().is_ok() {}
            if let Some(now) = &mut desk.host.window.hold().now {
                now.until = 0.0;
            }
        }
        assert_eq!(desk.end(), "Too many attempts to pair. Try again.");
        assert!(!desk.host.is_open() && desk.quiet());
    }

    #[test]
    fn too_late() {
        let desk = Desk::new();
        let mut mac = Joiner::new(&desk, "192.0.2.1");
        desk.host.tick();
        mac.start().unwrap();
        assert_eq!(desk.end(), "asked");
        // The window waits for those that compare the digits, not for more
        desk.host.window.hold().until = Some(now() - 1.0);
        desk.host.tick();
        assert!(desk.host.is_open() && desk.quiet());
        desk.host.window.hold().now.as_mut().unwrap().until = now() - 1.0;
        desk.host.tick();
        assert_eq!(desk.end(), "Nobody answered in time");
        wait_for("end", || !desk.host.is_open());
        assert_eq!(mac.confirm(true).unwrap_err(), OVER);
        desk.host.open(Duration::ZERO);
        thread::sleep(Duration::from_millis(5));
        assert!(mac.first().is_err());
        desk.host.tick();
        assert_eq!(desk.end(), "The time for pairing is over");
        desk.host.tick();
        assert!(desk.quiet());
    }

    #[test]
    fn nonsense() {
        let desk = Desk::new();
        let mac = Joiner::new(&desk, "192.0.2.1");
        for msg in [json!({}), json!([]), json!(null), json!({"cert": 5}), json!({"cert": to_pem(&mac.me.cert)}),
                    json!({"cert": to_pem(&desk.host.me.cert), "commit": "0".repeat(64)})] {
            assert!(mac.say("1", msg.clone()).is_err());
            for step in ["2", "3"] {
                assert_eq!(mac.say(step, msg.clone()).unwrap_err(), OVER);
            }
        }
        assert_eq!(mac.say("4", json!({})).unwrap_err(), "unknown step");
        assert!(desk.quiet() && desk.host.is_open());
    }
}
