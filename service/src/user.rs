// SPDX-License-Identifier: GPL-2.0-only
//! The people with an account on this computer: whose Downloads files go to, and with whose rights.
//!
//! The service may do anything. So it does nothing of its own accord in a home folder: what came in is given
//! to the user and moved with that user's rights.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::{Error, Result};

#[cfg_attr(target_os = "linux", path = "user/linux.rs")]
#[cfg_attr(windows, path = "user/windows.rs")]
mod system;

pub use system::User;
#[cfg(windows)]
pub use system::{Access, Token, private_dir};
#[cfg(target_os = "linux")]
pub use system::{MOVE, move_as_user, uid};

impl User {
    /// Move everything in this folder of the service's into the user's Downloads; the folder is gone then. If that
    /// fails it stays, with what is still in it.
    pub fn take(&self, from: &Path) -> Result<Vec<PathBuf>> {
        let files = self.move_all(from).map_err(|e| Error::bad(format!("{e} (they are in {})", from.display())))?;
        if let Err(e) = std::fs::remove_dir_all(from) {
            log::warn!("{}: {e}", from.display());
        }
        Ok(files)
    }

    /// As it was kept in a file
    pub fn from_json(v: &Value) -> Option<User> {
        User::parse(&v.as_str().map_or_else(|| v.to_string(), String::from))
    }
}
