// SPDX-License-Identifier: GPL-2.0-only
//! A desktop and its user, for the tests.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Mutex;
use std::time::Duration;

use super::copy::TEXT;
use super::data::text_content;
use super::hub::{Changed, Desktop, Lost};
use super::wayland::OWN_MIME;
use super::{Board, Content, Data, Selection, Told, now};
use crate::util::Lock;
use crate::{Error, Result};

/// A desktop's clipboard, without the desktop
#[derive(Default)]
pub struct Desk {
    now: Mutex<(Selection, Content)>,
    /// How often one of our own put something there
    pub offers: AtomicUsize,
    /// It does not take anything at the moment
    pub broken: AtomicBool,
    /// There is no desktop
    pub gone: AtomicBool,
    connected: AtomicBool,
    pub tell: Mutex<Option<(Changed, Lost)>>,
}

impl Desk {
    /// Somebody copied something here
    pub fn copy(&self, content: Content) -> Selection {
        self.set(content, None)
    }

    /// The same, and those who asked for it are told
    pub fn copy_text(&self, text: &str) {
        let selection = self.copy(text_content(text));
        if let Some((changed, _)) = &*self.tell.hold() {
            changed(&selection);
        }
    }

    fn set(&self, content: Content, more: Option<&str>) -> Selection {
        let mut selection = Selection::default();
        (selection.mimes, selection.at) = (content.keys().cloned().chain(more.map(String::from)).collect(), now());
        *self.now.hold() = (selection.clone(), content);
        selection
    }

    pub fn get(&self, mime: &str) -> Option<Data> {
        self.now.hold().1.get(mime).cloned()
    }

    pub fn text(&self) -> String {
        self.get(TEXT).map(|t| String::from_utf8(t.get().unwrap().to_vec()).unwrap()).unwrap_or_default()
    }

    pub fn offers(&self) -> usize {
        self.offers.load(Ordering::Acquire)
    }

    /// The desktop crashes
    pub fn crash(&self) {
        self.gone.store(true, Ordering::Release);
        self.connected.store(false, Ordering::Release);
        *self.now.hold() = Default::default();
        if let Some((_, lost)) = &*self.tell.hold() {
            lost();
        }
    }
}

impl Board for Desk {
    fn selection(&self) -> Selection {
        self.now.hold().0.clone()
    }

    fn read(&self, selection: &Selection, mime: &str, limit: usize, _: Duration) -> Option<Vec<u8>> {
        if self.now.hold().0.at != selection.at {
            return None;
        }
        self.get(mime)?.get().ok().map(|raw| raw.to_vec()).filter(|raw| raw.len() <= limit)
    }

    fn offer(&self, content: Content) -> Result<String> {
        if self.broken.load(Ordering::Acquire) {
            return Err(Error::bad("the desktop does not answer"));
        }
        self.set(content, Some(&format!("{OWN_MIME}t")));
        self.offers.fetch_add(1, Ordering::AcqRel);
        Ok("t".into())
    }
}

impl Desktop for Desk {
    fn start(&self) -> Result<()> {
        if self.gone.load(Ordering::Acquire) {
            return Err(Error::bad("No desktop"));
        }
        self.connected.store(true, Ordering::Release);
        Ok(())
    }

    fn stop(&self) {
        self.connected.store(false, Ordering::Release);
    }

    fn connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }
}

/// Says what the user is told
pub struct Ear(Mutex<Sender<String>>);

impl Ear {
    pub fn new(say: Sender<String>) -> Ear {
        Ear(Mutex::new(say))
    }

    fn say(&self, what: String) {
        let _ = self.0.hold().send(what);
    }
}

impl Told for Ear {
    fn copied(&self, who: &str, what: &str) {
        self.say(format!("{what} from {who}"));
    }

    fn notice(&self, text: &str) {
        self.say(text.into());
    }

    fn pair(&self, name: &str, digits: &str) {
        self.say(format!("{name} {}", digits.len()));
    }

    fn pair_end(&self, name: Option<&str>, why: &str) {
        self.say(format!("{name:?} {why}"));
    }

    fn allow(&self, id: &str, name: &str) {
        self.say(format!("{name} {id}?"));
    }
}
