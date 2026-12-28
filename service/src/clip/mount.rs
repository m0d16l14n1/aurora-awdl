// SPDX-License-Identifier: GPL-2.0-only
//! Files that are on another device, as files here: a small read-only FUSE file system.
//!
//! A file manager reads the list of copied files just to label its Paste action, so downloading cannot start
//! there. Instead the list names files in this mount. They have their names and sizes at once, and their
//! bytes come over the network when somebody reads them: the paste is an ordinary copy, with the file
//! manager's own progress bar and Cancel button.
//!
//! It speaks the kernel's protocol directly (linux/fuse.h, 7.31); fusermount3 does the mounting, so no
//! library and no privileges are needed.

use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::io::{self, IoSlice};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use indexmap::IndexMap;

use super::{fd, private_dir};
use crate::fds::{self, Alarm};
use crate::program::{ask, on_path};
use crate::util::{Lock, unix_time};
use crate::{Error, Result};

const LOOKUP: u32 = 1;
const FORGET: u32 = 2;
const GETATTR: u32 = 3;
const OPEN: u32 = 14;
const READ: u32 = 15;
const STATFS: u32 = 17;
const RELEASE: u32 = 18;
const FLUSH: u32 = 25;
const INIT: u32 = 26;
const OPENDIR: u32 = 27;
const READDIR: u32 = 28;
const RELEASEDIR: u32 = 29;
const ACCESS: u32 = 34;
const INTERRUPT: u32 = 36;
const DESTROY: u32 = 38;
const BATCH_FORGET: u32 = 42;

const ASYNC_READ: u32 = 1 << 0;
const PARALLEL_DIROPS: u32 = 1 << 18;
const KEEP_CACHE: u32 = 1 << 1;
/// Closing a file waits for no answer: there is nothing to write. Kernels before 5.18 do not know this.
const NO_FLUSH: u32 = 1 << 5;
/// Seconds the kernel may keep names and sizes: nothing here changes
const VALID: u64 = 3600;
const MAX_READ: u32 = 128 << 10;
/// The kernel takes no longer ones
const MAX_NAME: usize = 1024;
/// Only the newest folders stay, but more than one, so that a copy which is still running is not cut off by
/// the next thing that is copied
const FOLDERS: usize = 4;
const ROOT: u64 = 1;

/// The bytes of a file from some place on. It is closed by dropping it. Nothing here may take for ever: a
/// program that waits for an answer cannot even be killed.
pub trait Stream: Send {
    /// The next ones, up to `n`. None at all at the end.
    fn read(&mut self, n: usize) -> io::Result<Vec<u8>>;
}

/// Gives the bytes from this offset on
pub type Open = Arc<dyn Fn(u64) -> io::Result<Box<dyn Stream>> + Send + Sync>;
/// Tells what is in a folder. It is asked when somebody looks, and once only if it knows.
pub type List = Arc<dyn Fn() -> io::Result<Vec<Entry>> + Send + Sync>;

#[derive(Clone)]
pub enum Kind {
    File(Open),
    Folder(List),
}

/// A file or folder to show
#[derive(Clone)]
pub struct Entry {
    pub name: String,
    pub size: u64,
    /// Seconds since 1970
    pub mtime: i64,
    pub kind: Kind,
}

impl Entry {
    fn is_folder(&self) -> bool {
        matches!(self.kind, Kind::Folder(_))
    }

    fn has_a_name(&self) -> bool {
        let name = &self.name[..];
        !matches!(name, "" | "." | "..") && !name.contains(['/', '\0']) && name.len() <= MAX_NAME
    }
}

// ------------------------------------------------------------------------------------------- one open file

/// Reads come in order most of the time, so one stream is kept going, and a little of what it brought: the
/// kernel reads ahead with several requests that may overtake each other.
struct Reader {
    entry: Entry,
    stream: Option<Box<dyn Stream>>,
    buf: Vec<u8>,
    base: u64,
    lost: bool,
}

impl Reader {
    const KEEP: usize = 4 << 20;
    /// Reading on to a place this near is faster than asking for it
    const SKIP: u64 = 4 << 20;

    fn read(&mut self, at: u64, n: u32) -> io::Result<&[u8]> {
        let n = self.entry.size.saturating_sub(at).min(n.into()) as usize;
        if n == 0 {
            return Ok(b"");
        }
        if self.lost {
            // The kernel has asked for more in advance: each would wait as long again
            return Err(io::ErrorKind::NotConnected.into());
        }
        if let Err(e) = self.fill(at, n) {
            log::debug!("reading a file of the other device at {at}: {e}");
            self.stream = None;
            // A socket that has a time limit says WouldBlock
            let slow = matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock);
            let again = if slow { Err(e) } else { self.fill(at, n) };
            if let Err(e) = again {
                log::info!("Reading a file from the other device failed: {e}");
                (self.stream, self.lost) = (None, true);
                return Err(e);
            }
        }
        if self.buf.len() > 2 * Self::KEEP + n {
            // What was asked for is at the end, or in what is kept before it
            let cut = (self.buf.len() - Self::KEEP).min((at - self.base) as usize);
            self.buf.drain(..cut);
            self.base += cut as u64;
        }
        let from = (at - self.base) as usize;
        Ok(&self.buf[from..from + n])
    }

    /// Have these bytes in the buffer.
    fn fill(&mut self, at: u64, n: usize) -> io::Result<()> {
        let end = self.base + self.buf.len() as u64;
        if self.stream.is_none() || at < self.base || at > end + Self::SKIP {
            let Kind::File(open) = &self.entry.kind else { return Err(io::ErrorKind::IsADirectory.into()) };
            self.stream = None;
            self.stream = Some(open(at)?);
            self.buf.clear();
            self.base = at;
        }
        let wanted = (at - self.base) as usize + n;
        while let Some(stream) = &mut self.stream && self.buf.len() < wanted {
            let piece = stream.read((wanted - self.buf.len()).min(1 << 20))?;
            if piece.is_empty() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the other device ended it early"));
            }
            self.buf.extend(piece);
        }
        Ok(())
    }
}

/// What a program asks of an open file: the question, where, how much
type Job = (Asked, u64, u32);

// ----------------------------------------------------------------------------------------- the file system

struct Node {
    entry: Entry,
    parent: u64,
    /// None: not asked for yet
    children: Option<IndexMap<String, u64>>,
    /// Held while somebody asks
    asking: Arc<Mutex<()>>,
}

#[derive(Default)]
struct Tree {
    nodes: HashMap<u64, Node>,
    last: u64,
    files: HashMap<u64, Sender<Job>>,
    last_file: u64,
}

fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

impl Tree {
    fn node(&self, id: u64) -> io::Result<&Node> {
        self.nodes.get(&id).ok_or_else(|| errno(libc::ESTALE))
    }

    fn children(&mut self, id: u64) -> &mut IndexMap<String, u64> {
        self.nodes.get_mut(&id).map(|n| &mut n.children).expect("a folder that is there").get_or_insert_default()
    }

    /// Add these. The names of those that can be shown
    fn add_all(&mut self, parent: u64, entries: Vec<Entry>) -> Vec<String> {
        let all = entries.len();
        let names: Vec<String> = entries.into_iter().filter_map(|entry| self.add(parent, entry)).collect();
        if names.len() < all {
            log::warn!("{} of {all} files of the other device have names that cannot be shown", all - names.len());
        }
        names
    }

    /// Its name, if it can be shown
    fn add(&mut self, parent: u64, entry: Entry) -> Option<String> {
        let name = entry.name.clone();
        if !entry.has_a_name() || self.children(parent).contains_key(&name) {
            return None;
        }
        self.last += 1;
        let id = self.last;
        self.nodes.insert(id, Node { entry, parent, children: None, asking: Arc::default() });
        self.children(parent).insert(name.clone(), id);
        Some(name)
    }

    fn remove(&mut self, id: u64) {
        let mut ids = vec![id];
        while let Some(id) = ids.pop() {
            if let Some(node) = self.nodes.remove(&id) {
                ids.extend(node.children.unwrap_or_default().into_values());
            }
        }
    }
}

/// The numbers of an answer, one after the other
#[derive(Default)]
struct Answer(Vec<u8>);

impl Answer {
    fn u16(mut self, numbers: &[u16]) -> Self {
        self.0.extend(numbers.iter().flat_map(|n| n.to_ne_bytes()));
        self
    }

    fn u32(mut self, numbers: &[u32]) -> Self {
        self.0.extend(numbers.iter().flat_map(|n| n.to_ne_bytes()));
        self
    }

    fn u64(mut self, numbers: &[u64]) -> Self {
        self.0.extend(numbers.iter().flat_map(|n| n.to_ne_bytes()));
        self
    }

    fn padded(mut self, size: usize) -> Vec<u8> {
        self.0.resize(size, 0);
        self.0
    }
}

/// The numbers of a question; what is missing is 0
struct Question<'a>(&'a [u8]);

impl Question<'_> {
    fn u32(&self, at: usize) -> u32 {
        self.0.get(at..at + 4).and_then(|n| n.try_into().ok()).map_or(0, u32::from_ne_bytes)
    }

    fn u64(&self, at: usize) -> u64 {
        self.0.get(at..at + 8).and_then(|n| n.try_into().ok()).map_or(0, u64::from_ne_bytes)
    }
}

const HEAD: usize = 40;

struct Files {
    tree: Mutex<Tree>,
    /// To the kernel. None at the end: whoever still waits for a file is let go when this is closed.
    line: Mutex<Option<Arc<OwnedFd>>>,
}

/// A question of the kernel that is answered later. Its program waits until it is, so it always is: with an
/// error if whoever had it is gone.
struct Asked {
    files: Arc<Files>,
    number: Option<u64>,
}

impl Asked {
    fn answer(mut self, answer: io::Result<&[u8]>) {
        if let Some(number) = self.number.take() {
            self.files.answer(number, answer);
        }
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        if let Some(number) = self.number {
            self.files.answer(number, Err(errno(libc::EIO)));
        }
    }
}

/// Ends it all when the loop is over, in whatever way
struct Ending(Arc<Files>);

impl Drop for Ending {
    fn drop(&mut self) {
        *self.0.line.hold() = None;
        let files = std::mem::take(&mut self.0.tree.hold().files);
        drop(files);
    }
}

impl Files {
    fn asked(self: &Arc<Self>, number: u64) -> Asked {
        Asked { files: self.clone(), number: Some(number) }
    }

    fn answer(&self, question: u64, answer: io::Result<&[u8]>) {
        // A copy, so that nobody waits here for another answer
        let Some(line) = self.line.hold().clone() else { return };
        let (data, code) = match answer {
            Ok(data) => (data, 0),
            Err(e) => (&b""[..], e.raw_os_error().unwrap_or(libc::EIO)),
        };
        let head = Answer::default().u32(&[16 + data.len() as u32, code.wrapping_neg() as u32]).u64(&[question]).0;
        let parts = [IoSlice::new(&head), IoSlice::new(data)];
        // SAFETY: an IoSlice is an iovec, and both live until the call returns
        if unsafe { libc::writev(line.as_raw_fd(), parts.as_ptr().cast(), 2) } < 0 {
            let e = io::Error::last_os_error();
            if !matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENODEV)) { // interrupted, or unmounted
                log::debug!("answering the kernel: {e}");
            }
        }
    }

    /// Answer the kernel until it is unmounted or the alarm rings.
    fn serve(self: &Arc<Self>, line: &OwnedFd, alarm: &Alarm) -> io::Result<()> {
        let mut buf = vec![0; 256 << 10];
        loop {
            fds::wait(&[line, alarm.fd()], None);
            if alarm.rang() {
                return Ok(());
            }
            let message = match fds::read(line, &mut buf) {
                Ok(Some(message)) if message.len() >= HEAD => message,
                Ok(Some(_)) => return Ok(()),
                Ok(None) => continue,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue, // interrupted
                Err(e) if e.raw_os_error() == Some(libc::ENODEV) => return Ok(()),
                Err(e) => return Err(e),
            };
            let (head, body) = message.split_at(HEAD);
            let head = Question(head);
            let (what, question, node) = (head.u32(4), head.u64(8), head.u64(16));
            match what {
                FORGET | BATCH_FORGET | INTERRUPT => {}
                DESTROY => return Ok(()),
                LOOKUP | READDIR if self.has_to_ask(node) => {
                    let (files, asked, body) = (self.clone(), self.asked(question), body.to_vec());
                    let run = move || asked.answer(files.look(what, node, &body).as_deref().map_err(copied));
                    if let Err(e) = thread::Builder::new().name("clip-list".into()).spawn(run) {
                        log::warn!("looking into a folder: {e}");
                    }
                }
                LOOKUP | READDIR => self.answer(question, self.look(what, node, body).as_deref().map_err(copied)),
                READ => {
                    let q = Question(body);
                    let file = self.tree.hold().files.get(&q.u64(0)).cloned();
                    match file {
                        // If nobody takes it any more, it is answered as it is dropped
                        Some(file) => drop(file.send((self.asked(question), q.u64(8), q.u32(16).min(MAX_READ)))),
                        None => self.answer(question, Err(errno(libc::EBADF))),
                    }
                }
                _ => self.answer(question, self.simple(what, node, body).as_deref().map_err(copied)),
            }
        }
    }

    /// The questions that are answered at once
    fn simple(&self, what: u32, id: u64, body: &[u8]) -> io::Result<Vec<u8>> {
        let q = Question(body);
        match what {
            INIT => {
                let (major, minor, ahead, flags) = (q.u32(0), q.u32(4), q.u32(8), q.u32(12));
                if major != 7 || minor < 23 {
                    log::warn!("The kernel speaks FUSE {major}.{minor}");
                    return Err(errno(libc::EPROTO));
                }
                let answer = Answer::default().u32(&[7, minor.min(31), ahead, flags & (ASYNC_READ | PARALLEL_DIROPS)]);
                Ok(answer.u16(&[16, 12]).u32(&[4096, 1]).padded(64))
            }
            GETATTR => {
                let valid = if id == ROOT { 0 } else { VALID };
                Ok(attributes(Answer::default().u64(&[valid, 0]), id, self.tree.hold().node(id)?))
            }
            OPEN => {
                let mut tree = self.tree.hold();
                let entry = tree.node(id)?.entry.clone();
                let (to, jobs) = channel();
                let reader = Reader { entry, stream: None, buf: Vec::new(), base: 0, lost: false };
                thread::Builder::new().name("clip-read".into()).spawn(move || Self::read(reader, &jobs))?;
                tree.last_file += 1;
                let number = tree.last_file;
                tree.files.insert(number, to);
                Ok(Answer::default().u64(&[number]).u32(&[KEEP_CACHE | NO_FLUSH, 0]).0)
            }
            RELEASE => {
                self.tree.hold().files.remove(&q.u64(0));
                Ok(Vec::new())
            }
            OPENDIR => self.tree.hold().node(id).map(|_| vec![0; 16]),
            RELEASEDIR | FLUSH | ACCESS => Ok(Vec::new()),
            STATFS => {
                let files = self.tree.hold().nodes.len() as u64;
                Ok(Answer::default().u64(&[0, 0, 0, files, 0]).u32(&[MAX_READ, 255, MAX_READ, 0]).padded(80))
            }
            _ => Err(errno(libc::ENOSYS)),
        }
    }

    fn has_to_ask(&self, id: u64) -> bool {
        self.tree.hold().nodes.get(&id).is_some_and(|n| n.children.is_none())
    }

    /// Know what is in this folder. That may go over the network: once for each.
    fn ask(&self, id: u64) -> io::Result<()> {
        let (list, asking) = match self.tree.hold().node(id)? {
            Node { entry: Entry { kind: Kind::Folder(list), .. }, asking, .. } => (list.clone(), asking.clone()),
            _ => return Err(errno(libc::ENOTDIR)),
        };
        let (_one, waited) = match asking.try_lock() {
            Ok(one) => (one, false),
            Err(TryLockError::Poisoned(one)) => (one.into_inner(), false),
            Err(TryLockError::WouldBlock) => (asking.hold(), true),
        };
        if !self.has_to_ask(id) {
            return Ok(());
        }
        if waited {
            // Whoever asked got nothing. If all who waited asked too, the last one would wait many times as long.
            return Err(errno(libc::EIO));
        }
        let found = list().inspect_err(|e| log::info!("Looking into a folder of the other device failed: {e}"))?;
        let mut tree = self.tree.hold();
        tree.node(id)?; // it may be gone by now
        tree.children(id);
        tree.add_all(id, found);
        Ok(())
    }

    fn look(&self, what: u32, id: u64, body: &[u8]) -> io::Result<Vec<u8>> {
        self.ask(id)?;
        let tree = self.tree.hold();
        let node = tree.node(id)?;
        let children = node.children.as_ref().ok_or_else(|| errno(libc::ESTALE))?;
        if what == LOOKUP {
            let name = body.split(|b| *b == 0).next().and_then(|name| str::from_utf8(name).ok()).unwrap_or_default();
            let child = *children.get(name).ok_or_else(|| errno(libc::ENOENT))?;
            // The root's own folders come and go
            let valid = if id == ROOT { 0 } else { VALID };
            return Ok(attributes(Answer::default().u64(&[child, 0, valid, valid, 0]), child, tree.node(child)?));
        }
        let (from, size) = (Question(body).u64(8) as usize, Question(body).u32(16).min(MAX_READ) as usize);
        let dots = [(".", id), ("..", node.parent)];
        let listing = dots.into_iter().chain(children.iter().map(|(name, id)| (name.as_str(), *id)));
        let mut out = Answer::default();
        for (i, (name, child)) in listing.enumerate().skip(from) {
            let folder = tree.nodes.get(&child).is_some_and(|n| n.entry.is_folder());
            let kind = if folder { libc::DT_DIR } else { libc::DT_REG };
            let end = (out.0.len() + 24 + name.len()).next_multiple_of(8);
            if end > size {
                break;
            }
            out = out.u64(&[child, i as u64 + 1]).u32(&[name.len() as u32, kind.into()]);
            out.0.extend(name.bytes());
            out.0.resize(end, 0);
        }
        Ok(out.0)
    }

    fn read(mut reader: Reader, jobs: &Receiver<Job>) {
        for (asked, at, n) in jobs {
            asked.answer(reader.read(at, n).map_err(|_| errno(libc::EIO)));
        }
    }
}

fn copied(e: &io::Error) -> io::Error {
    errno(e.raw_os_error().unwrap_or(libc::EIO))
}

fn attributes(answer: Answer, id: u64, node: &Node) -> Vec<u8> {
    let size = if node.entry.is_folder() { 0 } else { node.entry.size };
    // Nothing can be written here, but a pasted copy takes this mode along and is the user's own
    let mode = if node.entry.is_folder() { libc::S_IFDIR | 0o755 } else { libc::S_IFREG | 0o644 };
    let time = node.entry.mtime.max(0) as u64;
    // SAFETY: plain system calls
    let (user, group) = unsafe { (libc::getuid(), libc::getgid()) };
    answer.u64(&[id, size, size.div_ceil(512), time, time, time]).u32(&[0, 0, 0, mode, 1, user, group, 0, MAX_READ, 0]).0
}

// ----------------------------------------------------------------------------------------------- the mount

/// The folder with the files of other devices. When it is dropped it is unmounted, and who still reads from
/// it gets an error at once.
pub struct Mount {
    path: PathBuf,
    /// The file system that is ours
    device: Option<(u32, u32)>,
    files: Arc<Files>,
    alarm: Arc<Alarm>,
    /// True at its end: the file system is gone
    thread: Option<JoinHandle<bool>>,
}

impl Mount {
    /// Mount it here. What a run before this one left there when it was killed is taken away first.
    pub fn start(path: &Path) -> Result<Mount> {
        if on_path("fusermount3").is_none() {
            return Err(Error::bad("the program fusermount3 (package fuse3) is missing"));
        }
        unmount(path);
        private_dir(path)?;
        let line = mount(path)?;
        let list: List = Arc::new(|| Ok(Vec::new()));
        let root = Entry { name: String::new(), size: 0, mtime: unix_time() as i64, kind: Kind::Folder(list) };
        let root = Node { entry: root, parent: ROOT, children: Some(IndexMap::new()), asking: Arc::default() };
        let tree = Tree { nodes: HashMap::from([(ROOT, root)]), last: ROOT, ..Tree::default() };
        let line = Arc::new(line);
        let files = Arc::new(Files { tree: Mutex::new(tree), line: Mutex::new(Some(line.clone())) });
        let mut mount = Mount { path: path.into(), device: device(path), files: files.clone(), alarm: Arc::new(Alarm::new()?), thread: None };
        let alarm = mount.alarm.clone();
        mount.thread = Some(thread::Builder::new().name("clip-files".into()).spawn(move || {
            let _end = Ending(files.clone());
            let end = files.serve(&line, &alarm);
            end.inspect_err(|e| log::warn!("The folder with the files of other devices ended: {e}")).is_ok()
        })?);
        Ok(mount)
    }

    /// False when somebody else unmounted it. We go on as long as a program has a file of it open, but by then
    /// nobody finds it here.
    pub fn works(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished()) && device(&self.path) == self.device
    }

    /// Is this folder still there?
    pub fn has(&self, folder: &str) -> bool {
        self.works() && self.files.tree.hold().children(ROOT).contains_key(folder)
    }

    /// Add a folder with these files, and tell where they are. Those that cannot have their name are left out.
    pub fn publish(&self, folder: &str, entries: Vec<Entry>) -> Vec<PathBuf> {
        let mut tree = self.files.tree.hold();
        if let Some(old) = tree.children(ROOT).shift_remove(folder) {
            tree.remove(old);
        }
        while tree.children(ROOT).len() >= FOLDERS && let Some((_, old)) = tree.children(ROOT).shift_remove_index(0) {
            tree.remove(old);
        }
        let list: List = Arc::new(|| Ok(Vec::new()));
        let entry = Entry { name: folder.into(), size: 0, mtime: unix_time() as i64, kind: Kind::Folder(list) };
        if tree.add(ROOT, entry).is_none() {
            return Vec::new();
        }
        let id = tree.last;
        tree.children(id);
        let base = self.path.join(folder);
        tree.add_all(id, entries).into_iter().map(|name| base.join(name)).collect()
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        // Somebody else may have unmounted it, and a newer one be here by now: that one stays. Its number may be the
        // one ours had, but only once ours is gone.
        let gone = self.thread.take_if(|t| t.is_finished()).is_some_and(|t| t.join().unwrap_or(false));
        if !gone && device(&self.path) == self.device {
            // First of all: nobody can come in any more, and nothing that follows waits for a program that reads
            unmount(&self.path);
        }
        self.alarm.ring();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_dir(&self.path);
    }
}

/// Can files be mounted on this computer?
pub fn available() -> bool {
    // SAFETY: a string that ends with a zero
    on_path("fusermount3").is_some() && unsafe { libc::access(c"/dev/fuse".as_ptr(), libc::R_OK | libc::W_OK) } == 0
}

/// The number of the file system that is mounted here. The kernel says it without a question to that file
/// system: it may be ours, and we would wait for ourselves.
fn device(path: &Path) -> Option<(u32, u32)> {
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: only numbers, which may be zero
    let mut about: libc::statx = unsafe { std::mem::zeroed() };
    let how = libc::AT_STATX_DONT_SYNC | libc::AT_SYMLINK_NOFOLLOW;
    // SAFETY: a string that ends with a zero, and room for the answer
    let failed = unsafe { libc::statx(libc::AT_FDCWD, path.as_ptr(), how, 0, &mut about) } != 0;
    (!failed).then_some((about.stx_dev_major, about.stx_dev_minor))
}

/// Take away what is mounted here, also if it is in use. Nothing happens if it is not a mount.
pub fn unmount(path: &Path) {
    let _ = ask(Command::new("fusermount3").args(["-u", "-z", "--"]).arg(path), Duration::from_secs(10));
}

/// The connection to the kernel
fn mount(path: &Path) -> Result<OwnedFd> {
    let (ours, theirs) = UnixStream::pair()?;
    let how = format!("ro,nosuid,nodev,noexec,fsname=aurora-clip,subtype=aurora-clip,max_read={MAX_READ}");
    let end = theirs.as_raw_fd();
    let mut run = Command::new("fusermount3");
    run.args(["-o", &how, "--"]).arg(path).env("_FUSE_COMMFD", end.to_string());
    // SAFETY: two plain system calls in the child: it keeps its end, and we read what it complains about
    unsafe {
        run.pre_exec(move || {
            if libc::fcntl(end, libc::F_SETFD, 0) < 0 || libc::dup2(1, 2) < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
        });
    }
    let (said, worked) = ask(&mut run, Duration::from_secs(10))?;
    if !worked {
        return Err(Error::bad(format!("fusermount3: {}", String::from_utf8_lossy(&said).trim())));
    }
    ours.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut fds = VecDeque::new();
    fd::receive(&ours, &mut [0], &mut fds)?;
    let line = fds.pop_front().ok_or_else(|| Error::bad("fusermount3 gave no connection"))?;
    fd::nonblocking(&line)?;
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clip::wait_for;
    use crate::util::TempDir;
    use std::fs;
    use std::io::Read;
    use std::os::unix::fs::{FileExt, MetadataExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    /// A file elsewhere: counts what was asked of it
    struct Remote {
        data: Vec<u8>,
        delay: Duration,
        fails_at: usize,
        opened: Mutex<Vec<u64>>,
        sent: AtomicUsize,
        closed: AtomicUsize,
    }

    struct Reading(Arc<Remote>, usize);

    impl Stream for Reading {
        fn read(&mut self, n: usize) -> io::Result<Vec<u8>> {
            thread::sleep(self.0.delay);
            if self.1 >= self.0.fails_at {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            let rest = &self.0.data[self.1.min(self.0.data.len())..];
            let piece = rest[..n.min(65536).min(rest.len())].to_vec();
            self.1 += piece.len();
            self.0.sent.fetch_add(piece.len(), Ordering::Relaxed);
            Ok(piece)
        }
    }

    impl Drop for Reading {
        fn drop(&mut self) {
            self.0.closed.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn remote(data: impl Into<Vec<u8>>, delay: u64, fails_at: usize) -> Arc<Remote> {
        let delay = Duration::from_millis(delay);
        Arc::new(Remote { data: data.into(), delay, fails_at, opened: Mutex::default(), sent: 0.into(), closed: 0.into() })
    }

    fn file(name: &str, r: &Arc<Remote>) -> Entry {
        let (r, size) = (r.clone(), r.data.len() as u64);
        let open: Open = Arc::new(move |at| {
            r.opened.hold().push(at);
            Ok(Box::new(Reading(r.clone(), at as usize)))
        });
        Entry { name: name.into(), size, mtime: 1_700_000_000, kind: Kind::File(open) }
    }

    fn plain(name: &str, data: &[u8]) -> Entry {
        file(name, &remote(data, 0, usize::MAX))
    }

    fn folder(name: &str, list: impl Fn() -> io::Result<Vec<Entry>> + Send + Sync + 'static) -> Entry {
        Entry { name: name.into(), size: 0, mtime: 0, kind: Kind::Folder(Arc::new(list)) }
    }

    fn noise(n: u32) -> Vec<u8> {
        (0..n).map(|i| (i.wrapping_mul(i) >> 9) as u8).collect()
    }

    fn names(path: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(path).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    fn begin() -> Option<(TempDir, Mount)> {
        if !available() {
            eprintln!("no FUSE here: not tested");
            return None;
        }
        let dir = TempDir::new();
        let mount = Mount::start(&dir.path().join("mnt")).unwrap();
        Some((dir, mount))
    }

    fn mounted(path: &Path) -> bool {
        fs::read_to_string("/proc/self/mounts").unwrap().contains(path.to_str().unwrap())
    }

    #[test]
    fn a_reader() {
        let r = remote(noise(20_000_000), 0, usize::MAX);
        let mut reader = Reader { entry: file("f", &r), stream: None, buf: Vec::new(), base: 0, lost: false };
        // In order, a little out of order, near, far, back, over the end
        let near = (0..150).flat_map(|i| [(i ^ 1) * 100_000]);
        for at in near.chain([17_000_000, 12_000_000, 15_900_000, 19_999_990, 0, 9_000_000, 20_000_000, u64::MAX]) {
            let rest = &r.data[(at as usize).min(r.data.len())..];
            assert!(reader.read(at, 100_000).unwrap() == &rest[..rest.len().min(100_000)], "{at}");
            assert!(reader.buf.len() <= 3 * Reader::KEEP);
        }
        assert_eq!(*r.opened.hold(), [100_000, 0, 0, 9_000_000]);
    }

    #[test]
    fn looking_loads_nothing() {
        let Some((_dir, mount)) = begin() else { return };
        let r = remote(vec![0; 5_000_000], 0, usize::MAX);
        let paths = mount.publish("one", vec![file("a b é.bin", &r), plain("../x", b""), plain("a b é.bin", b"")]);
        assert_eq!(paths, [mount.path.join("one/a b é.bin")], "each name once, and none that leads elsewhere");
        let about = paths[0].metadata().unwrap();
        assert_eq!((about.len(), about.mtime(), about.uid()), (5_000_000, 1_700_000_000, unsafe { libc::getuid() }));
        assert_eq!(names(&mount.path.join("one")), ["a b é.bin"]);
        assert!(r.opened.hold().is_empty());
        assert!(fs::write(&paths[0], "x").is_err());
        assert_eq!(mount.path.join("one/other").metadata().unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_large_file() {
        let Some((dir, mount)) = begin() else { return };
        let r = remote(noise(20_000_000), 0, usize::MAX);
        let paths = mount.publish("one", vec![file("big.bin", &r)]);
        let out = dir.path().join("out");
        fs::copy(&paths[0], &out).unwrap();
        assert!(fs::read(&out).unwrap() == r.data);
        assert_eq!(out.metadata().unwrap().mode() & 0o777, 0o644, "a pasted file is the user's");
        assert!(r.opened.hold().len() <= 2);
        // Here and there
        let paths = mount.publish("two", vec![file("big.bin", &r)]);
        let open = fs::File::open(&paths[0]).unwrap();
        for at in [11_000_000, 5, 6_000_000, 19_999_990, 0] {
            let mut buf = [0; 1000];
            let n = open.read_at(&mut buf, at as u64).unwrap();
            assert!(buf[..n] == r.data[at..r.data.len().min(at + 1000)] && n >= 10);
        }
        drop(open);
        wait_for("end of the streams", || r.closed.load(Ordering::Relaxed) == r.opened.hold().len());
    }

    #[test]
    fn a_folder() {
        let Some((_dir, mount)) = begin() else { return };
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let list = move || {
            count.fetch_add(1, Ordering::Relaxed);
            let mut all = vec![plain("f.txt", b"inside"), folder("empty", || Ok(Vec::new()))];
            all.extend((0..5000).map(|i| plain(&format!("n{i}"), i.to_string().as_bytes())));
            Ok(all)
        };
        let paths = mount.publish("one", vec![folder("Folder", list), folder("lost", || Err(io::ErrorKind::TimedOut.into()))]);
        assert!(paths[0].is_dir() && asked.load(Ordering::Relaxed) == 0);
        assert_eq!(names(&paths[0]).len(), 5002);
        assert_eq!(fs::read(paths[0].join("f.txt")).unwrap(), b"inside");
        assert_eq!(fs::read(paths[0].join("n4999")).unwrap(), b"4999");
        assert!(names(&paths[0].join("empty")).is_empty());
        assert_eq!(asked.load(Ordering::Relaxed), 1);
        // One that cannot be listed is an error, not an empty folder
        assert!(fs::read_dir(&paths[1]).and_then(|mut d| d.next().unwrap()).is_err());
    }

    #[test]
    fn the_other_side_goes() {
        let Some((dir, mount)) = begin() else { return };
        let r = remote(vec![0; 3_000_000], 0, 1_000_000);
        let paths = mount.publish("one", vec![file("big.bin", &r)]);
        assert!(fs::copy(&paths[0], dir.path().join("out")).is_err());
        let paths = mount.publish("two", vec![plain("f", b"fine")]);
        assert_eq!(fs::read(&paths[0]).unwrap(), b"fine");
    }

    #[test]
    fn a_socket_with_a_time_limit() {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let open: Open = Arc::new(move |_| {
            count.fetch_add(1, Ordering::Relaxed);
            Err(io::ErrorKind::WouldBlock.into())
        });
        let entry = Entry { name: "f".into(), size: 9, mtime: 0, kind: Kind::File(open) };
        let mut reader = Reader { entry, stream: None, buf: Vec::new(), base: 0, lost: false };
        assert!(reader.read(0, 9).is_err() && reader.read(0, 9).is_err());
        assert_eq!(asked.load(Ordering::Relaxed), 1, "it is not waited for twice");
    }

    #[test]
    fn everybody_gets_an_answer() {
        let Some((_dir, mount)) = begin() else { return };
        let open: Open = Arc::new(|_| panic!("as meant"));
        let bad = Entry { name: "bad".into(), size: 1 << 20, mtime: 0, kind: Kind::File(open) };
        let paths = mount.publish("one", vec![bad, folder("worse", || panic!("as meant")), plain("good", b"fine")]);
        let (file, inside) = (paths[0].clone(), paths[1].join("x"));
        let reading = thread::spawn(move || fs::read(file).is_err());
        let looking = thread::spawn(move || inside.metadata().is_err());
        wait_for("answer", || reading.is_finished() && looking.is_finished());
        assert!(reading.join().unwrap() && looking.join().unwrap());
        assert_eq!(fs::read(&paths[2]).unwrap(), b"fine");
    }

    #[test]
    fn many_look_into_a_folder_that_does_not_answer() {
        let Some((_dir, mount)) = begin() else { return };
        let paths = mount.publish("one", vec![folder("far", || {
            thread::sleep(Duration::from_millis(500));
            Err(io::ErrorKind::TimedOut.into())
        })]);
        let began = Instant::now();
        let all: Vec<_> = (0..8).map(|i| paths[0].join(i.to_string())).map(|p| thread::spawn(move || p.metadata().is_err())).collect();
        assert!(all.into_iter().all(|t| t.join().unwrap()));
        assert!(began.elapsed() < Duration::from_millis(1500), "{:?}", began.elapsed());
    }

    #[test]
    fn a_hostile_list() {
        let Some((_dir, mount)) = begin() else { return };
        let bad = ["..", ".", "", "a/b", "../../x", "/etc/passwd", "a\0b"].map(str::to_string).into_iter().chain(["x".repeat(MAX_NAME + 1)]);
        let list = bad.chain((0..49_000).map(|i| format!("n{i}"))).chain((0..1000).map(|_| "n0".into()));
        let list: Vec<String> = list.collect();
        let paths = mount.publish("one", vec![folder("f", move || Ok(list.iter().map(|n| plain(n, b"x")).collect()))]);
        let began = Instant::now();
        assert_eq!(names(&paths[0]).len(), 49_000);
        assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
    }

    #[test]
    fn a_slow_one_does_not_hold_the_others() {
        let Some((_dir, mount)) = begin() else { return };
        let slow = mount.publish("slow", vec![file("a", &remote(vec![0; 10_000_000], 500, usize::MAX))]);
        let fast = mount.publish("fast", vec![plain("b", b"quick")]);
        let reading = thread::spawn(move || fs::read(&slow[0]));
        thread::sleep(Duration::from_millis(100));
        let began = Instant::now();
        assert_eq!(fs::read(&fast[0]).unwrap(), b"quick");
        assert!(began.elapsed() < Duration::from_millis(400));
        drop(mount);
        assert!(reading.join().unwrap().is_err());
    }

    #[test]
    fn only_the_newest_stay() {
        let Some((_dir, mount)) = begin() else { return };
        let last = (0..6).map(|i| mount.publish(&format!("c{i}"), vec![plain("f", b"x")])).last().unwrap();
        assert_eq!(names(&mount.path), ["c2", "c3", "c4", "c5"]);
        assert_eq!(fs::read(&last[0]).unwrap(), b"x");
        assert_eq!(mount.files.tree.hold().nodes.len(), 1 + 4 * 2);
    }

    #[test]
    fn unmounted_while_somebody_reads() {
        let Some((_dir, mount)) = begin() else { return };
        let path = mount.path.clone();
        // One that brings a little now and then, and one from which nothing comes at all
        let (r, dead) = (remote(vec![0; 50_000_000], 50, usize::MAX), remote(vec![0; 1000], 30_000, usize::MAX));
        let paths = mount.publish("one", vec![file("a", &r), file("b", &dead), folder("c", || {
            thread::sleep(Duration::from_secs(30));
            Ok(Vec::new())
        })]);
        let readers = paths[..2].iter().cloned().map(|p| thread::spawn(move || fs::read(p).is_err()));
        let looker = paths[2].join("x");
        let threads: Vec<_> = readers.chain([thread::spawn(move || looker.metadata().is_err())]).collect();
        wait_for("beginning", || r.sent.load(Ordering::Relaxed) > 0 && dead.opened.hold().len() == 1);
        let began = Instant::now();
        drop(mount);
        assert!(threads.into_iter().all(|t| t.join().unwrap()), "no whole file from half of it");
        assert!(began.elapsed() < Duration::from_secs(3));
        assert!(!mounted(&path) && !path.exists());
    }

    /// Somebody else unmounts it, and a program still has a file of it open: that one can read on, but nobody
    /// finds here what is new.
    #[test]
    fn unmounted_with_a_file_open() {
        let Some((_dir, mount)) = begin() else { return };
        let open = fs::File::open(&mount.publish("one", vec![plain("f", b"fine")])[0]).unwrap();
        assert!(mount.works() && mount.has("one"));
        unmount(&mount.path);
        assert!(!mounted(&mount.path));
        assert!(!mount.works() && !mount.has("one"));
        assert_eq!(open.read_at(&mut [0; 9], 0).unwrap(), 4);
    }

    /// Somebody else unmounts it, and a new one takes its place: that one stays when the old one ends.
    #[test]
    fn the_end_of_an_old_one() {
        for in_use in [false, true] {
            let Some((_dir, old)) = begin() else { return };
            let open = in_use.then(|| fs::File::open(&old.publish("one", vec![plain("f", b"old")])[0]).unwrap());
            unmount(&old.path);
            let new = Mount::start(&old.path).unwrap();
            drop(old);
            assert!(new.works(), "in use: {in_use}");
            assert_eq!(fs::read(&new.publish("two", vec![plain("g", b"new")])[0]).unwrap(), b"new");
            drop(open);
        }
    }

    /// A child has all that we have open until its program starts, the line to the kernel too, so the end of the mount
    /// waits for it. As it starts, it closes the files. If that had to wait for our answer, it would for ever.
    #[test]
    fn a_child_that_starts_late() {
        let Some((_dir, mount)) = begin() else { return };
        let open = fs::File::open(&mount.publish("one", vec![plain("f", b"x")])[0]).unwrap();
        let connection = libc::minor(open.metadata().unwrap().dev());
        let (mut here, there) = UnixStream::pair().unwrap();
        let file = open.as_raw_fd();
        let child = thread::spawn(move || {
            let mut late = Command::new("true");
            // SAFETY: plain system calls. The file is closed in the child only.
            unsafe {
                late.pre_exec(move || {
                    libc::write(there.as_raw_fd(), [0u8].as_ptr().cast(), 1);
                    libc::usleep(300_000);
                    libc::close(file);
                    Ok(())
                });
            }
            late.status().unwrap().success()
        });
        here.read_exact(&mut [0]).unwrap();
        drop(mount);
        let reading = thread::spawn(move || open.read_at(&mut [0], 0).is_err());
        let began = Instant::now();
        while !(child.is_finished() && reading.is_finished()) && began.elapsed() < Duration::from_secs(5) {
            thread::sleep(Duration::from_millis(10));
        }
        let ended = child.is_finished() && reading.is_finished();
        if !ended {
            let _ = fs::write(format!("/sys/fs/fuse/connections/{connection}/abort"), "1"); // nothing else ends it
        }
        assert!(child.join().unwrap() && reading.join().unwrap());
        assert!(ended, "they wait for each other");
    }

    #[test]
    fn left_by_a_run_that_was_killed() {
        let Some((_dir, old)) = begin() else { return };
        let path = old.path.clone();
        let open = fs::read_dir(&path).unwrap(); // in use
        let mount = Mount::start(&path).unwrap();
        drop(open);
        assert!(!old.works());
        wait_for("end of the old one", || old.thread.as_ref().unwrap().is_finished());
        assert!(mount.works());
        assert_eq!(fs::read(&mount.publish("x", vec![plain("z", b"y")])[0]).unwrap(), b"y");
        std::mem::forget(old); // it was killed: it does not unmount this one
        drop(mount);
        assert!(!mounted(&path));
    }
}
