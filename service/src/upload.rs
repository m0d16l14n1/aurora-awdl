// SPDX-License-Identifier: GPL-2.0-only
//! One incoming upload, whatever carries it: HTTPS and HTTP/3 share this.
//!
//! - `UploadGrants`: only a request that was accepted lets a sender's upload in.
//! - `IncomingUpload`: the body on its way to the disk, and the receiver's hooks. However it ends (whole,
//!   broken, cancelled, the connection gone while we answer), the hooks hear it exactly once, and an
//!   upload that failed leaves nothing behind.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::archive::{self, Extractor, MAX_EXTRACT};
use crate::serve::{Busy, Place};
use crate::util::{Lock, hex, token_hex, unless_it_panics};
use crate::{Error, Result};

/// No byte of an upload for this long: the sender is gone. AWDL goes silent for many seconds at a time
/// (18 s seen), and the sender's TCP backs off on top of that.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// An upload is unpacked in a folder of its own with this name, inside the receive folder. What is in one
/// when nothing is running is the first part of an upload that a kill or a power cut ended.
pub const PART_PREFIX: &str = ".awdl-part-";

/// More headers than this no message may have. A real /Upload has 9 (315 bytes with their names), over HTTP/3 four
/// more. Each costs us some hundred bytes, and the sender as little as one.
pub const MAX_FIELDS: usize = 100;

/// The headers of a request or an answer
#[derive(Clone, Debug, Default)]
pub struct Headers(pub Vec<(String, String)>);

impl Headers {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn text(&self, name: &str) -> &str {
        self.get(name).unwrap_or_default()
    }

    pub fn add(&mut self, name: &str, value: impl Into<String>) {
        self.0.push((name.into(), value.into()));
    }
}

/// Stops something from any thread; may be called more than once
pub type Cancel = Arc<dyn Fn() + Send + Sync>;

/// An upload that has begun
pub struct Started<'a> {
    pub id: &'a str,
    pub remote: &'a str,
    /// Bytes, if the sender said how many (0: it did not)
    pub total: u64,
    pub cancel: Cancel,
    /// The ID the accepted request was granted under
    pub ask: &'a str,
}

/// Who takes the files
pub trait Receiver: Send + Sync {
    fn dir(&self) -> PathBuf;
    fn grants(&self) -> &UploadGrants;
    /// Keep the start of uploads that could not be read in here
    fn keep_failed_dir(&self) -> Option<PathBuf> {
        None
    }
    /// The most bytes there is room for where the files go in the end. None: `dir` alone counts.
    fn room(&self) -> Option<u64> {
        None
    }
    fn started(&self, _: Started) {}
    fn progress(&self, _id: &str, _remote: &str, _done: u64, _total: u64) {}
    /// The files are whole and yours. False: they could not be handed over.
    fn received(&self, id: &str, files: &[PathBuf], remote: &str) -> bool;
    fn ended(&self, _id: &str, _remote: &str, _ok: bool, _error: &str) {}
}

/// An address without its scope, as the key for "the same sender".
pub fn peer_key(remote: &str) -> String {
    remote.split('%').next().unwrap_or_default().trim().to_lowercase()
}

/// One accepted request, good for one upload.
#[derive(Clone)]
pub struct UploadGrant {
    number: u64,
    until: Instant,
    /// An upload on it broke off, or nobody waits for one any more: the next yes ends it
    stale: bool,
    /// Until when we wait for the upload, once the connection it was given on has ended
    wait: Option<Instant>,
    /// Keeps the connection open that it was given on
    busy: Option<Arc<Busy>>,
    pub wrapper_dirs: HashSet<String>,
    pub max_bytes: u64,
    /// The receiver's own name for the request
    pub id: String,
}

/// Who may upload: an accepted request opens the door for that sender's next upload.
///
/// Without it anyone in radio range could send an upload straight away and put files into the user's
/// Downloads with no question asked. The HTTPS and HTTP/3 servers share one instance, since a sender may
/// ask on one and upload on the other.
pub struct UploadGrants {
    waiting: Mutex<HashMap<String, VecDeque<UploadGrant>>>,
    last: AtomicU64,
    /// How long we wait for an upload after the connection of its yes has ended. The yes itself holds on: a
    /// phone may lose the connection while it fetches the originals, and come back with them on another.
    left: Duration,
}

impl UploadGrants {
    /// A phone may have to fetch the originals from its cloud first
    pub const TTL: Duration = Duration::from_secs(900);

    pub fn new(left: Duration) -> Self {
        UploadGrants { waiting: Mutex::default(), last: AtomicU64::new(0), left }
    }

    /// The number of the new grant. The sender starts afresh: what it did not get through before is not
    /// what comes next, and has other limits.
    pub fn grant(&self, remote: &str, files: &[Value], id: &str) -> u64 {
        let number = self.last.fetch_add(1, Ordering::Relaxed) + 1;
        let grant = UploadGrant {
            number, until: Instant::now() + Self::TTL, stale: false, wait: None, busy: None,
            wrapper_dirs: archive::ask_wrapper_dirs(files),
            max_bytes: archive::ask_size_limit(files),
            id: id.into(),
        };
        let mut all = self.waiting.hold();
        let waiting = all.entry(peer_key(remote)).or_default();
        waiting.retain(|g| !g.stale);
        waiting.push_back(grant);
        number
    }

    /// A grant of this sender that is still good: the oldest of `first`, or else of all. It is used up by this.
    pub fn take(&self, remote: &str, first: &[u64]) -> Option<UploadGrant> {
        let now = Instant::now();
        let mut all = self.waiting.hold();
        let waiting = all.get_mut(&peer_key(remote))?;
        let good = |g: &UploadGrant| g.until > now;
        let at = waiting.iter().position(|g| good(g) && first.contains(&g.number)).or_else(|| waiting.iter().position(good))?;
        waiting.remove(at).map(|g| UploadGrant { busy: None, ..g })
    }

    /// The user took this yes back before the sender made use of it.
    pub fn revoke(&self, remote: &str, id: &str) {
        if let Some(waiting) = self.waiting.hold().get_mut(&peer_key(remote)) {
            waiting.retain(|g| g.id != id);
        }
    }

    /// The upload did not even begin
    pub fn put_back(&self, remote: &str, grant: UploadGrant) {
        self.waiting.hold().entry(peer_key(remote)).or_default().push_front(grant);
    }

    /// The upload broke off: the same yes still covers another try, which has its time from now on (a big
    /// file may have taken longer than TTL already).
    pub fn again(&self, remote: &str, grant: UploadGrant) {
        self.put_back(remote, UploadGrant { until: grant.until.max(Instant::now() + Self::TTL), stale: true, wait: None, ..grant });
    }

    /// The connection this was given on is `busy` until it is used.
    fn keep(&self, remote: &str, number: u64, busy: Busy) {
        if let Some(g) = self.waiting.hold().get_mut(&peer_key(remote)).and_then(|w| w.iter_mut().find(|g| g.number == number)) {
            g.busy = Some(Arc::new(busy));
        }
    }

    /// The connection these were given on has ended.
    fn leave(&self, remote: &str, numbers: &[u64]) {
        let until = Instant::now() + self.left;
        if let Some(waiting) = self.waiting.hold().get_mut(&peer_key(remote)) {
            for g in waiting.iter_mut().filter(|g| !g.stale && numbers.contains(&g.number)) {
                g.wait = Some(until);
            }
        }
    }

    /// Those that ran out go. Returns the receiver's names for them, and for those we no longer wait for.
    pub fn sweep(&self) -> Vec<String> {
        let (now, mut out) = (Instant::now(), Vec::new());
        self.waiting.hold().retain(|_, waiting| {
            waiting.retain_mut(|g| {
                let good = g.until > now;
                let given_up = g.wait.take_if(|wait| *wait <= now).is_some();
                g.stale |= given_up;
                if !good || given_up {
                    out.push(g.id.clone());
                }
                good
            });
            !waiting.is_empty()
        });
        out
    }

    pub fn clear(&self) {
        self.waiting.hold().clear();
    }
}

/// What was granted over one connection. Its own uploads come first for that: a sender may have two shares
/// under way at once.
pub struct Granted {
    to: Arc<dyn Receiver>,
    pub place: Arc<Place>,
    numbers: Mutex<Vec<u64>>,
}

impl Granted {
    pub fn new(to: Arc<dyn Receiver>, place: Arc<Place>) -> Granted {
        Granted { to, place, numbers: Mutex::default() }
    }

    pub fn add(&self, number: u64) {
        self.to.grants().keep(&self.place.remote, number, self.place.busy());
        self.numbers.hold().push(number);
    }

    /// For an upload that comes over this connection
    pub fn take(&self) -> Option<UploadGrant> {
        self.to.grants().take(&self.place.remote, &self.numbers.hold())
    }
}

impl Drop for Granted {
    fn drop(&mut self) {
        self.to.grants().leave(&self.place.remote, &self.numbers.hold());
    }
}

const PROGRESS_EVERY: Duration = Duration::from_millis(200);
const KEEP_BYTES: usize = 256 << 10;
/// Uploads kept per folder; a phone that refuses tries again several times a minute
const KEEP_MAX: usize = 8;

/// Feed it the body; then call `deliver` or `failed`.
pub struct IncomingUpload {
    to: Arc<dyn Receiver>,
    pub id: String,
    remote: String,
    headers: Headers,
    grant: Option<UploadGrant>,
    started: Instant,
    cancelled: Arc<AtomicBool>,
    pub files: Vec<PathBuf>,
    /// The first bytes, for the log and for an upload we cannot read
    sample: Vec<u8>,
    sample_max: usize,
    ended: bool,
    last_progress: Option<Instant>,
    total: u64,
    part: PathBuf,
    extractor: Extractor,
}

impl IncomingUpload {
    /// `cancel` ends the connection the body comes over
    pub fn new(to: Arc<dyn Receiver>, remote: &str, headers: Headers, grant: Option<UploadGrant>,
               id_prefix: &str, cancel: Cancel) -> Result<Self> {
        let id = format!("{id_prefix}{}", token_hex(6));
        let part = to.dir().join(format!("{PART_PREFIX}{id}"));
        let (max, wrappers) = grant.as_ref().map_or((MAX_EXTRACT, HashSet::new()), |g| (g.max_bytes, g.wrapper_dirs.clone()));
        let mut extractor = Extractor::new(&part, headers.text("Content-Encoding"), max, wrappers)?;
        if let Some(room) = to.room() {
            extractor.set_room(room);
        }
        let up = IncomingUpload {
            total: headers.text("TotalBytes").trim().parse().unwrap_or(0),
            sample_max: if to.keep_failed_dir().is_some() { KEEP_BYTES } else { 32 },
            to, id, remote: remote.into(), headers, grant, started: Instant::now(), cancelled: Arc::default(),
            files: Vec::new(), sample: Vec::new(), ended: false, last_progress: None, part, extractor,
        };
        let cancelled = up.cancelled.clone();
        up.to.started(Started {
            id: &up.id, remote, total: up.total, ask: up.grant.as_ref().map_or("", |g| &g.id),
            cancel: Arc::new(move || {
                cancelled.store(true, Ordering::Release);
                cancel();
            }),
        });
        Ok(up)
    }

    pub fn check_cancelled(&self) -> Result<()> {
        if self.cancelled.load(Ordering::Acquire) { Err(Error::Cancelled) } else { Ok(()) }
    }

    /// The next bytes of the body. True once the archive is whole (then call `deliver`).
    pub fn feed(&mut self, data: &[u8]) -> Result<bool> {
        self.check_cancelled()?;
        let room = self.sample_max - self.sample.len();
        self.sample.extend_from_slice(&data[..data.len().min(room)]);
        let whole = self.extractor.feed(data)?;
        self.tell_progress(self.extractor.extracted_bytes(), false);
        if whole {
            self.whole()?;
        }
        Ok(whole)
    }

    /// The body has ended: an error unless the archive is whole.
    pub fn finish(&mut self) -> Result<()> {
        self.check_cancelled()?;
        self.whole()
    }

    fn whole(&mut self) -> Result<()> {
        let files = self.extractor.finish()?;
        self.files = archive::settle(&self.part.canonicalize()?, &files, &self.to.dir())?;
        Ok(())
    }

    pub fn wire_bytes(&self) -> u64 {
        self.extractor.wire_bytes
    }

    fn tell_progress(&mut self, done: u64, now: bool) {
        if now || self.last_progress.is_none_or(|t| t.elapsed() >= PROGRESS_EVERY) {
            self.last_progress = Some(Instant::now());
            self.to.progress(&self.id, &self.remote, done, self.total);
        }
    }

    /// The files are the receiver's now. Do this even if our answer did not reach the sender.
    pub fn deliver(&mut self, how: &str) {
        if std::mem::replace(&mut self.ended, true) {
            return;
        }
        let took = self.started.elapsed().as_secs_f64().max(1e-3);
        let done = self.extractor.extracted_bytes();
        let h = |name| self.headers.text(name);
        log::info!(
            "Upload: {} bytes ({done} extracted) in {took:.1} s ({:.1} MB/s), Content-Type {:?}, Content-Encoding {:?}, \
             Transfer-Encoding {:?}, TotalBytes {:?}, body ended by {how}, first bytes {}",
            self.wire_bytes(), done as f64 / took / 1e6, h("Content-Type"), h("Content-Encoding"),
            h("Transfer-Encoding"), h("TotalBytes"), hex(&self.sample[..self.sample.len().min(16)]),
        );
        log::info!("Received {} file(s) into {}", self.files.len(), self.to.dir().display());
        self.total = self.total.max(done);
        self.tell_progress(self.total, true);
        // It reads links, which are the sender's bytes
        let ok = unless_it_panics(|| Ok(self.to.received(&self.id, &self.files, &self.remote))).unwrap_or(false);
        self.to.ended(&self.id, &self.remote, ok, if ok { "" } else { "could not hand over the files" });
    }

    /// The upload did not work out: remove what it wrote and say so.
    pub fn failed(&mut self, error: &Error) {
        if std::mem::replace(&mut self.ended, true) {
            return;
        }
        let wire = self.wire_bytes();
        self.extractor.abort();
        let _ = std::fs::remove_dir_all(&self.part);
        let why = if self.check_cancelled().is_err() {
            log::info!("Upload from {} cancelled after {wire} bytes", self.remote);
            "cancelled".to_string()
        } else {
            log::warn!("Upload from {} failed after {wire} bytes: {error}", self.remote);
            if let Some(grant) = self.grant.take() {
                self.to.grants().again(&self.remote, grant);
            }
            if let Some(dir) = self.to.keep_failed_dir().filter(|_| !self.sample.is_empty()) {
                keep_failed_upload(&dir, &self.headers, &self.sample);
            }
            error.to_string()
        };
        self.to.ended(&self.id, &self.remote, false, &why);
    }
}

impl Drop for IncomingUpload {
    fn drop(&mut self) {
        self.failed(&Error::bad("the connection ended"));
    }
}

/// Keep the start of an upload we could not unpack (it is the sender's file: results only).
fn keep_failed_upload(dir: &Path, headers: &Headers, body: &[u8]) {
    let keep = || -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let kept = std::fs::read_dir(dir)?.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "bin")).count();
        if kept >= KEEP_MAX {
            log::info!("Not keeping another upload: {KEEP_MAX} already in {}", dir.display());
            return Ok(());
        }
        let stem = dir.join(format!("upload-{}-{}", crate::util::unix_time() as u64, token_hex(2)));
        std::fs::write(stem.with_extension("bin"), body)?;
        let text: String = headers.0.iter().map(|(n, v)| format!("{n}: {v}\n")).collect();
        std::fs::write(stem.with_extension("headers.txt"), text)?;
        log::warn!("Kept the upload for analysis: {}.bin", stem.display());
        Ok(())
    };
    if let Err(e) = keep() {
        log::warn!("could not keep the upload: {e}");
    }
}
