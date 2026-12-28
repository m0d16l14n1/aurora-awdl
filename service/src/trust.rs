// SPDX-License-Identifier: GPL-2.0-only
//! Known devices, and the user's own mail addresses and phone numbers, kept in one JSON file.
//!
//! A device is known by its SenderID, else by its certificate, else by its name. A phone does not keep
//! one SenderID for good, so a device can have several. The addresses go (hashed) into the Bluetooth
//! wake frames, so that devices that receive from contacts only wake up.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{Value, json};

use crate::Result;
use crate::names::shown_name;
use crate::util::{self, Lock, sha256_hex, unix_time};

const MAX_OLDER_IDS: usize = 16;

pub const RECEIVE_MODES: [&str; 3] = ["off", "contacts", "everyone"];

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TrustedDevice {
    pub id: String,
    pub name: String,
    pub model: String,
    /// The one it was last trusted with
    pub sender_id: String,
    /// Those it had before, the newest first
    pub older_ids: Vec<String>,
    pub cert_sha256: String,
    pub auto_accept: bool,
    pub trusted_at: f64,
    pub last_seen: f64,
}

impl TrustedDevice {
    pub fn as_json(&self) -> Value {
        json!({
            "id": self.id, "name": self.name, "model": self.model, "sender_id": self.sender_id,
            "cert_sha256": self.cert_sha256, "auto_accept": self.auto_accept,
            "trusted_at": self.trusted_at as i64, "last_seen": self.last_seen as i64,
        })
    }

    fn stored(&self) -> Value {
        let mut v = self.as_json();
        v["trusted_at"] = self.trusted_at.into();
        v["last_seen"] = self.last_seen.into();
        if !self.older_ids.is_empty() {
            v["older_ids"] = json!(self.older_ids);
        }
        v
    }

    fn has_id(&self, folded_id: &str) -> bool {
        !folded_id.is_empty() && std::iter::once(&self.sender_id).chain(&self.older_ids).any(|id| folded(id) == folded_id)
    }

    /// Whether a device of this name and model can be the same one under a new SenderID
    fn is_like(&self, t: &Trust) -> bool {
        let (ours, model) = (given(&self.model), given(t.model));
        same_name(&self.name, t.name) && (ours.is_empty() || model.is_empty() || ours == model)
    }

    fn take_id(&mut self, id: &str) {
        if id.is_empty() || folded(&self.sender_id) == folded(id) {
            return;
        }
        let old = std::mem::replace(&mut self.sender_id, id.into());
        self.older_ids.retain(|x| folded(x) != folded(id));
        if !old.is_empty() {
            self.older_ids.insert(0, old);
        }
        self.older_ids.truncate(MAX_OLDER_IDS);
    }

    fn load(v: &Value) -> Option<Self> {
        let text = |key: &str| v[key].as_str().unwrap_or_default().to_string();
        let id = text("id");
        (!id.is_empty()).then(|| TrustedDevice {
            id,
            name: v["name"].as_str().unwrap_or("Device").into(),
            model: text("model"),
            sender_id: text("sender_id"),
            older_ids: v["older_ids"].as_array().into_iter().flatten().filter_map(|id| id.as_str())
                .map(String::from).take(MAX_OLDER_IDS).collect(),
            cert_sha256: text("cert_sha256"),
            auto_accept: v["auto_accept"].as_bool().unwrap_or(true),
            trusted_at: v["trusted_at"].as_f64().unwrap_or(0.0),
            last_seen: v["last_seen"].as_f64().unwrap_or(0.0),
        })
    }
}

fn folded(id: &str) -> String {
    id.trim().to_lowercase()
}

/// A name or a model as the device gave it, "" where it gave none ("Unknown" is our own word for that)
fn given(text: &str) -> String {
    let text = shown_name(text).to_lowercase();
    if text == "unknown" { String::new() } else { text }
}

fn same_name(a: &str, b: &str) -> bool {
    let (a, b) = (given(a), given(b));
    !a.is_empty() && a == b
}

/// A lasting key for a device, from the strongest thing we know it by.
pub fn device_key(sender_id: &str, cert_sha256: &str, name: &str) -> String {
    if !sender_id.is_empty() {
        return format!("sid:{}", folded(sender_id));
    }
    if !cert_sha256.is_empty() {
        return format!("cert:{}", folded(cert_sha256).chars().take(32).collect::<String>());
    }
    format!("name:{}", &sha256_hex(folded(name).as_bytes())[..16])
}

/// The SenderID we ask with: always the same on one machine, so that a receiver that trusts us
/// ("Known Devices") knows us again. It does not give away the machine ID it is made from.
pub fn own_sender_id() -> String {
    match machine_id() {
        Some(id) => sha256_hex(format!("aurora-awdl-sender\0{id}").as_bytes())[..12].into(),
        None => util::token_hex(6),
    }
}

#[cfg(unix)]
fn machine_id() -> Option<String> {
    let id = std::fs::read_to_string("/etc/machine-id").ok()?.trim().to_string();
    (!id.is_empty() && id.is_ascii()).then_some(id)
}

#[cfg(windows)]
fn machine_id() -> Option<String> {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    let (mut id, mut size) = ([0u16; 64], 128);
    // SAFETY: both names end with a zero, and the size is that of the buffer in bytes
    let rc = unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, util::wide(r"SOFTWARE\Microsoft\Cryptography").as_ptr(), util::wide("MachineGuid").as_ptr(),
                     RRF_RT_REG_SZ, std::ptr::null_mut(), id.as_mut_ptr().cast(), &mut size)
    };
    let id = String::from_utf16_lossy(&id).trim_end_matches('\0').to_lowercase();
    (rc == 0 && !id.is_empty()).then_some(id)
}

#[derive(Default)]
struct Inner {
    devices: Vec<TrustedDevice>, // in the order they were added, as in the file
    contacts: Vec<String>,
}

/// What to remember about a device that is to be trusted
#[derive(Clone, Debug, Default)]
pub struct Trust<'a> {
    pub name: &'a str,
    pub model: &'a str,
    pub sender_id: &'a str,
    pub cert_sha256: &'a str,
    pub auto_accept: bool,
}

#[derive(Default)]
pub struct TrustStore {
    path: Option<PathBuf>,
    inner: Mutex<Inner>,
}

impl TrustStore {
    pub fn new(path: Option<PathBuf>) -> Self {
        let inner = path.as_deref().and_then(Self::load).unwrap_or_default();
        TrustStore { path, inner: Mutex::new(inner) }
    }

    fn load(path: &Path) -> Option<Inner> {
        let raw = std::fs::read_to_string(path).ok()?;
        let v: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("could not read the known devices in {}: {e}", path.display());
                return None;
            }
        };
        let mut inner = Inner::default();
        for dev in v["devices"].as_array().into_iter().flatten().filter_map(TrustedDevice::load) {
            match inner.devices.iter_mut().find(|d| d.id == dev.id) {
                Some(old) => *old = dev,
                None => inner.devices.push(dev),
            }
        }
        inner.contacts = v["contacts"].as_array().into_iter().flatten()
            .filter_map(|c| c.as_str()).map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect();
        Some(inner)
    }

    fn save(&self, inner: &Inner) {
        let Some(path) = &self.path else { return };
        let v = json!({
            "devices": inner.devices.iter().map(TrustedDevice::stored).collect::<Vec<_>>(),
            "contacts": inner.contacts,
        });
        let write = || -> Result<()> {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let tmp = path.with_extension("json.tmp");
            std::fs::write(&tmp, serde_json::to_string_pretty(&v).unwrap_or_default())?;
            Ok(std::fs::rename(&tmp, path)?)
        };
        if let Err(e) = write() {
            log::warn!("could not save the known devices in {}: {e}", path.display());
        }
    }

    /// Sorted by name
    pub fn devices(&self) -> Vec<TrustedDevice> {
        let mut out = self.inner.hold().devices.clone();
        out.sort_by_cached_key(|d| (d.name.to_lowercase(), d.id.clone()));
        out
    }

    pub fn contacts(&self) -> Vec<String> {
        self.inner.hold().contacts.clone()
    }

    pub fn set_contacts<S: AsRef<str>>(&self, contacts: &[S]) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        let cleaned: Vec<String> = contacts.iter().map(|c| c.as_ref().trim())
            .filter(|c| !c.is_empty() && seen.insert(c.to_lowercase())).map(String::from).collect();
        let mut inner = self.inner.hold();
        inner.contacts = cleaned.clone();
        self.save(&inner);
        cleaned
    }

    pub fn trust(&self, t: &Trust) -> TrustedDevice {
        let now = unix_time();
        let key = device_key(t.sender_id, t.cert_sha256, t.name);
        let mut inner = self.inner.hold();
        let id = folded(t.sender_id);
        let at = inner.devices.iter().position(|d| d.id == key || d.has_id(&id))
            .or_else(|| inner.devices.iter().position(|d| d.is_like(t)));
        let dev = match at.map(|at| &mut inner.devices[at]) {
            Some(d) => {
                for (old, new) in [(&mut d.name, t.name), (&mut d.model, t.model), (&mut d.cert_sha256, t.cert_sha256)] {
                    if !new.is_empty() && new != "Unknown" {
                        *old = new.into();
                    }
                }
                d.take_id(t.sender_id);
                d.auto_accept = t.auto_accept;
                d.last_seen = now;
                d.clone()
            }
            None => {
                let d = TrustedDevice {
                    id: key,
                    name: if t.name.is_empty() { "Known Device" } else { t.name }.into(),
                    model: t.model.into(),
                    sender_id: t.sender_id.into(),
                    older_ids: vec![],
                    cert_sha256: t.cert_sha256.into(),
                    auto_accept: t.auto_accept,
                    trusted_at: now,
                    last_seen: now,
                };
                inner.devices.push(d.clone());
                d
            }
        };
        self.save(&inner);
        dev
    }

    pub fn untrust(&self, id: &str) -> bool {
        let mut inner = self.inner.hold();
        let before = inner.devices.len();
        inner.devices.retain(|d| d.id != id);
        let removed = inner.devices.len() != before;
        if removed {
            self.save(&inner);
        }
        removed
    }

    /// The known device a request comes from, by what no other device has: its SenderID, else its
    /// certificate. By name alone only where nothing stronger was ever known about the device.
    pub fn find(&self, sender_id: &str, cert_sha256: &str, name: &str) -> Option<TrustedDevice> {
        let (sid, cert) = (folded(sender_id), folded(cert_sha256));
        let mut inner = self.inner.hold();
        let devs = &inner.devices;
        let by = |f: &dyn Fn(&TrustedDevice) -> bool| devs.iter().position(f);
        let at = by(&|d| d.has_id(&sid))
            .or_else(|| (!cert.is_empty()).then(|| by(&|d| folded(&d.cert_sha256) == cert)).flatten())
            .or_else(|| by(&|d| d.sender_id.is_empty() && d.cert_sha256.is_empty() && same_name(&d.name, name)))?;
        inner.devices[at].last_seen = unix_time();
        Some(inner.devices[at].clone())
    }

    /// Whether a known device has this name. Anyone can take any name, and a phone may come with a new
    /// SenderID: enough to ask the person here about it, not to let it in.
    pub fn is_named(&self, name: &str) -> bool {
        self.inner.hold().devices.iter().any(|d| same_name(&d.name, name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn phone(sender_id: &str) -> Trust<'_> {
        Trust { name: "Phone", model: "iPhone", sender_id, auto_accept: true, ..Trust::default() }
    }

    #[test]
    fn one_device_with_several_ids() {
        let dir = crate::util::TempDir::new();
        let path = dir.path().join("known.json");
        let known = TrustStore::new(Some(path.clone()));
        known.trust(&Trust { model: "Unknown", ..phone("a") });
        for id in ["b", "A", "c", "b"] {
            known.trust(&phone(id));
        }
        for known in [&known, &TrustStore::new(Some(path))] {
            assert_eq!(known.devices().len(), 1);
            assert_eq!((known.devices()[0].model.as_str(), known.devices()[0].sender_id.as_str()), ("iPhone", "b"));
            assert_eq!(known.devices()[0].older_ids.len(), 2);
            assert!(["a", "B", "c"].iter().all(|id| known.find(id, "", "").is_some()));
            assert!(known.find("d", "", "Phone").is_none() && known.is_named(" phone"));
        }
        assert!(known.untrust(&known.devices()[0].id) && known.find("a", "", "").is_none());
    }

    #[test]
    fn devices_that_are_not_the_same() {
        let known = TrustStore::new(None);
        known.trust(&phone("a"));
        known.trust(&Trust { model: "iPad", ..phone("b") });
        // Those that say nothing about themselves have nothing in common
        for id in ["c", "d"] {
            known.trust(&Trust { name: "Unknown", model: "Unknown", ..phone(id) });
        }
        assert_eq!(known.devices().len(), 4);
        assert!(!known.is_named("Unknown") && !known.is_named(""));
    }

    #[test]
    fn it_keeps_the_newest_ids() {
        let known = TrustStore::new(None);
        for n in 0..40 {
            known.trust(&phone(&format!("id{n}")));
        }
        assert_eq!(known.devices()[0].older_ids.len(), MAX_OLDER_IDS);
        assert!(known.find("id39", "", "").is_some() && known.find("id23", "", "").is_some() && known.find("id22", "", "").is_none());
    }
}
