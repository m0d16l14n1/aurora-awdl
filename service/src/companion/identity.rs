// SPDX-License-Identifier: GPL-2.0-only AND MIT
//! Who we are to the user's Apple devices: the identity files that the user brought from their own Mac.
//! They are read where they are, and nothing of them is ever logged.

use std::path::Path;

use serde_json::Value as Json;

use super::opack::Value;
use crate::util::{hex, unbase64};
use crate::{Error, Result};

pub const IDENTITY_FILE: &str = "rapport_identity.json";
pub const IDS_FILE: &str = "rapport_ids.json";

#[derive(Clone)]
pub struct Identity {
    /// The Ed25519 key that signs for us
    pub seed: Vec<u8>,
    pub public: Vec<u8>,
    /// Without it every request for the clipboard is refused
    pub ids_id: String,
    /// The public keys of the account's other devices, as far as they are in the files
    pub others: Vec<Vec<u8>>,
}

impl Identity {
    pub fn load(folder: &Path) -> Result<Identity> {
        let read = |name: &str| -> Result<Json> {
            serde_json::from_slice(&std::fs::read(folder.join(name))?).map_err(|e| Error::bad(format!("cannot read {name}: {e}")))
        };
        let items = read(IDENTITY_FILE)?;
        let entries: Vec<Value> = items.as_array().into_iter().flatten()
            .filter_map(|item| Value::decode(&unbase64(item["data"].as_str()?)?).ok()).collect();
        let key = |entry: &Value, name| Some(entry.get(name)?.data()?.to_vec());
        let keys = entries.iter().find_map(|entry| Some((key(entry, "edSK")?, key(entry, "edPK")?)));
        let (seed, public) = keys.ok_or_else(|| Error::bad(format!("no key in {IDENTITY_FILE}")))?;
        let ids_id = read(IDS_FILE)?["idsDeviceID"].as_str().unwrap_or_default().to_string();
        if ids_id.is_empty() {
            return Err(Error::bad(format!("no idsDeviceID in {IDS_FILE}")));
        }
        let others = entries.iter().filter_map(|entry| key(entry, "edPK")).filter(|k| *k != public).collect();
        Ok(Identity { seed, public, ids_id, others })
    }

    /// Our name for ourselves on a connection: always the same for one identity
    pub fn device_id(&self) -> String {
        use md5::{Digest, Md5};
        hex(&Md5::digest(format!("rapport-device-info:{}", hex(&self.public))))[..12].into()
    }
}
