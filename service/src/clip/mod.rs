// SPDX-License-Identifier: GPL-2.0-only
//! The clipboard of the desktop, and sharing it with devices that were paired (a Mac with the helper in mac/).
//!
//! - `copy`: something that was copied, the way both devices describe it to each other
//! - `data`: what a copied thing looks like on the clipboard, the types that programs ask for
//! - `wayland`: the clipboard itself
//! - `mount`: files that are still on the other device, as files here
//! - `pair`: which devices may take part, and how one becomes one of them
//! - `share`: the clipboard shared with them
//! - `apple`: what is copied on the user's Apple devices, with nothing installed there
//! - `hub`: all of it for one desktop session, with its switch
//! - `screen`: whether the screen is locked, while which nobody pastes
//!
//! ```no_run
//! # use std::{path::Path, sync::Arc};
//! # use awdl::{Result, clip::{Clipboard, Latest, Share, Told}};
//! struct User;
//! impl Told for User {
//!     fn copied(&self, who: &str, what: &str) { println!("{what} from {who}") }
//! }
//! # fn main() -> Result<()> {
//! let latest = Arc::new(Latest::default()); // one for all that puts something on this clipboard
//! let (changes, changed) = std::sync::mpsc::channel();
//! let clipboard = Arc::new(Clipboard::new(move |selection| { let _ = changes.send(selection.clone()); }, || {}));
//! let share = Share::new(Path::new("paired"), clipboard.clone(), latest.clone(), Path::new("pasted"), Arc::new(User));
//! clipboard.start()?;
//! share.start();
//! for selection in changed {
//!     if selection.token().is_none() {
//!         latest.copied(selection.at);
//!         share.local_change(&selection);
//!     }
//! }
//! # Ok(()) }
//! ```

pub mod apple;
pub mod copy;
pub mod data;
mod fd;
pub mod hub;
pub mod lan;
pub mod mount;
pub mod pair;
pub mod screen;
pub mod share;
#[cfg(test)]
pub(crate) mod testing;
mod told;
mod tree;
mod want;
pub mod wayland;

use std::path::Path;
use std::sync::Mutex;

use crate::cert::write_private;
use crate::util::{Lock, since_boot};
use crate::Result;

pub use copy::{Content, Copy, Data};
pub use hub::Hub;
pub use pair::Device;
pub use share::Share;
pub use told::Told;
pub use wayland::{Board, Clipboard, Selection};

/// Seconds on a clock that goes on while the computer sleeps. All ages of copies are measured with it.
pub fn now() -> f64 {
    since_boot().as_secs_f64()
}

/// When what is on the clipboard was copied, here or on any other device. There is one of these for a
/// clipboard, and everything that puts something there goes by it: an older copy never replaces a newer one,
/// whatever way the two came.
pub struct Latest(Mutex<f64>);

impl Default for Latest {
    fn default() -> Self {
        Latest(Mutex::new(f64::NEG_INFINITY))
    }
}

impl Latest {
    pub fn at(&self) -> f64 {
        *self.0.hold()
    }

    /// Somebody copied something here at this time.
    pub fn copied(&self, at: f64) {
        let mut latest = self.0.hold();
        *latest = latest.max(at);
    }

    /// `put` puts what was copied at this time on the clipboard. That is not done, and the answer is None, if
    /// something newer is there; if it fails, nothing has changed.
    pub fn put<T>(&self, at: f64, put: impl FnOnce() -> Result<T>) -> Result<Option<T>> {
        let mut latest = self.0.hold();
        if at.is_nan() || at <= *latest {
            return Ok(None);
        }
        let done = put()?;
        *latest = at;
        Ok(Some(done))
    }
}

/// Write a file nobody else can read. Whoever reads it meanwhile gets the old one or the new one, whole.
pub fn replace_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut new = path.as_os_str().to_owned();
    new.push(".tmp");
    write_private(new.as_ref(), data)?;
    Ok(std::fs::rename(new, path)?)
}

/// A folder nobody else can look into, and those above it
pub fn private_dir(path: &Path) -> std::io::Result<()> {
    let mut how = std::fs::DirBuilder::new();
    std::os::unix::fs::DirBuilderExt::mode(how.recursive(true), 0o700);
    how.create(path)
}

#[cfg(test)]
#[track_caller]
pub(crate) fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !done() {
        assert!(std::time::Instant::now() < end, "no {what}");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    #[test]
    fn the_newer_one_wins() {
        let latest = Latest::default();
        latest.copied(10.0);
        // From whom it comes makes no difference
        assert_eq!(latest.put(9.0, || Ok("the phone's")).unwrap(), None);
        assert_eq!(latest.put(11.0, || Ok("the Mac's")).unwrap(), Some("the Mac's"));
        assert_eq!(latest.put(10.5, || Ok("the phone's")).unwrap(), None);
        assert_eq!(latest.put(f64::NAN, || Ok(())).unwrap(), None);
        assert!(latest.put(12.0, || Err::<(), _>(Error::bad("no desktop"))).is_err());
        assert_eq!(latest.at(), 11.0);
        latest.copied(5.0);
        assert_eq!(latest.at(), 11.0);
    }
}
