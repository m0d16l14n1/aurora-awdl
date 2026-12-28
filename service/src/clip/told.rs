// SPDX-License-Identifier: GPL-2.0-only

/// What the user is to know. Called from any thread, with nothing locked.
pub trait Told: Send + Sync {
    /// Something from this device was put on the clipboard: "text", "picture", "2 files", or the name of a file
    fn copied(&self, _who: &str, _what: &str) {}
    /// A sentence for the user
    fn notice(&self, _text: &str) {}
    /// Something about the devices has changed
    fn state(&self) {}
    /// A device wants to pair: show the digits, then call `answer`
    fn pair(&self, _name: &str, _digits: &str) {}
    /// Paired with this device, or why not
    fn pair_end(&self, _name: Option<&str>, _why: &str) {}
}
