// SPDX-License-Identifier: GPL-2.0-only
//! Known devices, and the user's own mail addresses and phone numbers, kept in one JSON file.
//!
//! A device is known by its SenderID, else by its certificate, else by its name. The addresses go
//! (hashed) into the Bluetooth wake frames, so that devices that receive from contacts only wake up.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{Value, json};

use crate::Result;
use crate::names::shown_name;
use crate::util::{self, Lock, sha256_hex, unix_time};

pub const RECEIVE_MODES: [&str; 3] = ["off", "contacts", "everyone"];

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TrustedDevice {
    pub id: String,
    pub name: String,
    pub model: String,
    pub sender_id: String,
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
        v
    }

    fn load(v: &Value) -> Option<Self> {
        let text = |key: &str| v[key].as_str().unwrap_or_default().to_string();
        let id = text("id");
        (!id.is_empty()).then(|| TrustedDevice {
            id,
            name: v["name"].as_str().unwrap_or("Device").into(),
            model: text("model"),
            sender_id: text("sender_id"),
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
        let dev = match inner.devices.iter_mut().find(|d| d.id == key) {
            Some(d) => {
                for (old, new) in [(&mut d.name, t.name), (&mut d.model, t.model),
                                   (&mut d.sender_id, t.sender_id), (&mut d.cert_sha256, t.cert_sha256)] {
                    if !new.is_empty() {
                        *old = new.into();
                    }
                }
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

    /// The known device a request comes from: by SenderID, else certificate, else its exact name.
    pub fn find(&self, sender_id: &str, cert_sha256: &str, name: &str) -> Option<TrustedDevice> {
        let (sid, cert, name) = (folded(sender_id), folded(cert_sha256), shown_name(name).to_lowercase());
        let mut inner = self.inner.hold();
        let devs = &inner.devices;
        let by = |f: &dyn Fn(&TrustedDevice) -> bool| devs.iter().position(f);
        let at = (!sid.is_empty()).then(|| by(&|d| folded(&d.sender_id) == sid)).flatten()
            .or_else(|| (!cert.is_empty()).then(|| by(&|d| folded(&d.cert_sha256) == cert)).flatten())
            // By name alone only where nothing stronger is known about the device
            .or_else(|| (!name.is_empty()).then(|| by(&|d| {
                d.sender_id.is_empty() && d.cert_sha256.is_empty() && shown_name(&d.name).to_lowercase() == name
            })).flatten())?;
        inner.devices[at].last_seen = unix_time();
        Some(inner.devices[at].clone())
    }
}
