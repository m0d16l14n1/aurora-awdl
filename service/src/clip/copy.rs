// SPDX-License-Identifier: GPL-2.0-only
//! One copied thing, the way both devices describe it to each other.
//!
//! A copy is told of, not sent: short text comes along, everything else is a type with its size or a file
//! with its name, and is asked for when it is needed.

use std::collections::HashSet;
use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use super::{now, private_dir};
use crate::util::{Lock, base64, token_hex};
use crate::{Error, Result};

pub const TEXT: &str = "text/plain";
pub const HTML: &str = "text/html";
pub const RTF: &str = "text/rtf";
pub const PNG: &str = "image/png";
/// What both sides know
pub const SHARED: [&str; 4] = [TEXT, HTML, RTF, PNG];

/// Up to this much travels with the news that something was copied; the rest when it is asked for
pub const INLINE_MAX: usize = 256 << 10;
/// Files in a folder
pub const MAX_LIST: usize = 50_000;

pub type Bytes = Arc<Vec<u8>>;
type Make = dyn Fn() -> io::Result<Bytes> + Send + Sync;

/// What is pasted: the bytes, or what makes them when somebody asks
#[derive(Clone)]
pub enum Data {
    Ready(Bytes),
    Later(Arc<Make>),
}

impl Data {
    /// Made each time it is asked for
    pub fn later(make: impl Fn() -> io::Result<Vec<u8>> + Send + Sync + 'static) -> Data {
        Data::Later(Arc::new(move || make().map(Arc::new)))
    }

    /// Made the first time it is asked for, and kept. One that failed is tried again.
    pub fn once(make: impl Fn() -> io::Result<Vec<u8>> + Send + Sync + 'static) -> Data {
        let kept: Mutex<Option<Bytes>> = Mutex::default();
        Data::Later(Arc::new(move || {
            let mut kept = kept.hold();
            if kept.is_none() {
                *kept = Some(Arc::new(make()?));
            }
            Ok(kept.clone().unwrap_or_default())
        }))
    }

    pub fn get(&self) -> io::Result<Bytes> {
        match self {
            Data::Ready(bytes) => Ok(bytes.clone()),
            Data::Later(make) => make(),
        }
    }
}

impl<T: Into<Vec<u8>>> From<T> for Data {
    fn from(bytes: T) -> Data {
        Data::Ready(Arc::new(bytes.into()))
    }
}

/// Types, and what is pasted in each. Programs prefer the first ones.
pub type Content = IndexMap<String, Data>;

/// Something copied on this device. Without any content: something the others must not have.
pub struct Copy {
    pub id: String,
    /// On the clock of `now`
    pub at: f64,
    pub data: Content,
    pub files: Vec<PathBuf>,
}

impl Copy {
    pub fn new(at: f64, data: Content, files: Vec<PathBuf>) -> Copy {
        Copy { id: token_hex(8), at, data, files }
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty() && self.files.is_empty()
    }

    /// The news of it. An error if the files are gone.
    pub fn describe(&self) -> io::Result<Value> {
        let (mut left, mut inline, mut types) = (INLINE_MAX, Map::new(), Map::new());
        for (mime, data) in &self.data {
            let size = match data {
                Data::Ready(bytes) => {
                    if bytes.len() <= left {
                        left -= bytes.len();
                        inline.insert(mime.clone(), base64(bytes).into());
                    }
                    bytes.len().into()
                }
                Data::Later(_) => (-1).into(),
            };
            types.insert(mime.clone(), size);
        }
        let files: io::Result<Vec<Value>> = self.files.iter().map(|path| {
            let about = path.metadata()?;
            let name = path.file_name().unwrap_or(OsStr::new("/")).to_string_lossy();
            let size = if about.is_dir() { 0 } else { about.len() };
            Ok(json!({"name": name, "size": size, "mtime": about.mtime(), "dir": about.is_dir()}))
        }).collect();
        Ok(json!({"id": self.id, "age": (now() - self.at).max(0.0), "data": inline, "types": types, "files": files?}))
    }
}

// ------------------------------------------------------------------------------- what is in a copied folder

/// The names in a path inside a copied folder. None if it could lead anywhere else.
pub fn split_path(path: &str) -> Option<Vec<&str>> {
    path.split('/').map(|p| (!matches!(p, "" | "." | "..") && !p.contains('\0') && p.len() <= 255).then_some(p)).collect()
}

fn gone(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, why)
}

/// A name in a folder that is open already. No links.
fn open_at(folder: &File, name: &OsStr, more: libc::c_int) -> io::Result<File> {
    let name = CString::new(name.as_bytes())?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | more;
    // SAFETY: the name ends with a zero; the new descriptor is ours
    match unsafe { libc::openat(folder.as_raw_fd(), name.as_ptr(), flags) } {
        -1 => Err(io::Error::last_os_error()),
        fd => Ok(unsafe { File::from_raw_fd(fd) }),
    }
}

/// A file that was copied (`inner` is empty), or one in a folder that was copied. Nothing else: no way up,
/// no links. `NotFound` if there is no such file.
pub fn open_inside(top: &Path, inner: &str) -> io::Result<File> {
    let find = || {
        let parts = if inner.is_empty() { Vec::new() } else { split_path(inner).ok_or_else(|| gone("no such file"))? };
        // The user may have copied a link itself; what is in a folder is taken as it is
        let mut at = File::options().read(true).custom_flags(libc::O_NONBLOCK).open(top)?;
        let mut here = top.to_path_buf();
        for (i, part) in parts.iter().enumerate() {
            let more = if i + 1 < parts.len() { libc::O_DIRECTORY } else { 0 };
            let mut name = OsStr::new(part).to_owned();
            at = match open_at(&at, &name, more) {
                // The other side knows a name that is no text only as `list_inside` writes it
                Err(e) if e.kind() == io::ErrorKind::NotFound && part.contains('\u{fffd}') => {
                    let same = |e: &fs::DirEntry| e.file_name().to_string_lossy() == *part;
                    name = fs::read_dir(&here)?.flatten().find(same).ok_or(e)?.file_name();
                    open_at(&at, &name, more)?
                }
                other => other?,
            };
            here.push(name);
        }
        if at.metadata()?.is_file() { Ok(at) } else { Err(gone("not a file")) }
    };
    find().map_err(|e: io::Error| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => e,
        _ => gone(&e.to_string()),
    })
}

/// Something in a copied folder
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub path: String,
    pub size: u64,
    pub mtime: i64,
    pub dir: bool,
}

impl Item {
    pub fn to_json(&self) -> Value {
        json!({"path": self.path, "size": self.size, "mtime": self.mtime, "dir": self.dir})
    }
}

/// All that is in a folder, each folder before what is in it
pub fn list_inside(top: &Path) -> Result<Vec<Item>> {
    /// A folder that is being looked through: what is left in it, and the names there were
    struct Level {
        path: PathBuf,
        prefix: String,
        left: std::vec::IntoIter<fs::DirEntry>,
        names: HashSet<String>,
    }
    let look = |path: PathBuf, prefix: String| -> io::Result<Level> {
        let mut entries = fs::read_dir(&path)?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(fs::DirEntry::file_name);
        Ok(Level { path, prefix, left: entries.into_iter(), names: HashSet::new() })
    };
    // Not a function that calls itself: folders can be nested deeper than the stack of a thread goes
    let (mut out, mut levels) = (Vec::new(), vec![look(top.into(), String::new())?]);
    while let Some(level) = levels.last_mut() {
        let Some(e) = level.left.next() else {
            levels.pop();
            continue;
        };
        let kind = e.file_type()?;
        if !kind.is_dir() && !kind.is_file() {
            continue;
        }
        if out.len() >= MAX_LIST {
            return Err(Error::bad("that folder has too many files"));
        }
        let name = e.file_name().to_string_lossy().into_owned();
        let path = format!("{}{name}", level.prefix);
        if !level.names.insert(name) {
            log::warn!("{}: two names that are no text look the same, one of them is left out", level.path.display());
            continue;
        }
        let about = e.metadata()?;
        out.push(Item { path: path.clone(), size: if kind.is_dir() { 0 } else { about.len() }, mtime: about.mtime(), dir: kind.is_dir() });
        if kind.is_dir() {
            levels.push(look(e.path(), path + "/")?);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------- files that came with a copy

/// A folder for files that came with a copy. They have to be there for as long as they can be pasted, so the
/// last few copies stay.
pub struct Shelf {
    root: PathBuf,
    boxes: AtomicU32,
    cleared: AtomicBool,
}

impl Shelf {
    const KEEP: usize = 3;

    pub fn new(root: &Path) -> Shelf {
        Shelf { root: root.into(), boxes: AtomicU32::new(0), cleared: AtomicBool::new(false) }
    }

    /// Throw away what an earlier run left. Only the first call does: what is there later may be on the
    /// clipboard. For the one instance that has the clipboard, not before.
    pub fn clear(&self) {
        if !self.cleared.swap(true, Ordering::AcqRel) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// An empty folder for one copy
    pub fn new_box(&self) -> io::Result<PathBuf> {
        private_dir(&self.root)?;
        let new = self.root.join(format!("{:04}", self.boxes.fetch_add(1, Ordering::Relaxed) + 1));
        let _ = fs::remove_dir_all(&new);
        private_dir(&new)?;
        Ok(new)
    }

    /// After a copy was put on the clipboard
    pub fn prune(&self) {
        let mut boxes: Vec<PathBuf> = fs::read_dir(&self.root).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
        // By number: 10000 comes after 9999
        boxes.sort_by_key(|b| b.file_name().and_then(OsStr::to_str).and_then(|n| n.parse::<u32>().ok()));
        for old in boxes.iter().rev().skip(Self::KEEP) {
            let _ = fs::remove_dir_all(old);
        }
    }

    /// Whether so many bytes fit, with enough left for the system to live
    pub fn room(&self, size: u64) -> bool {
        const RESERVE: u64 = 1 << 30;
        let there = self.root.ancestors().find(|p| p.exists());
        there.and_then(free).is_some_and(|free| free >= size.saturating_add(RESERVE))
    }
}

fn free(path: &Path) -> Option<u64> {
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: the path ends with a zero, and the other pointer leads to a statvfs, which may be all zeros
    unsafe {
        let mut about: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(path.as_ptr(), &mut about) == 0).then(|| about.f_bavail as u64 * about.f_frsize as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TempDir;
    use std::io::Read;

    #[test]
    fn made_once() {
        let asked = Arc::new(AtomicU32::new(0));
        let count = asked.clone();
        let data = Data::once(move || match count.fetch_add(1, Ordering::Relaxed) {
            0 => Err(gone("not yet")),
            _ => Ok(b"x".to_vec()),
        });
        assert!(data.get().is_err());
        assert_eq!((data.get().unwrap(), data.clone().get().unwrap()), (Arc::new(b"x".to_vec()), Arc::new(b"x".to_vec())));
        assert_eq!(asked.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn the_news_of_a_copy() {
        let dir = TempDir::new();
        fs::write(dir.path().join("a.txt"), "abc").unwrap();
        let data = Content::from([(TEXT.into(), "hi".into()), (HTML.into(), vec![b'x'; INLINE_MAX].into()), (PNG.into(), Data::later(|| Ok(vec![])))]);
        let copy = Copy::new(now() - 5.0, data, vec![dir.path().join("a.txt"), dir.path().into()]);
        let news = copy.describe().unwrap();
        assert_eq!(news["data"], json!({"text/plain": "aGk="}), "no room for the other one");
        assert_eq!(news["types"], json!({"text/plain": 2, "text/html": INLINE_MAX, "image/png": -1}));
        assert_eq!((&news["files"][0]["name"], &news["files"][0]["size"], &news["files"][1]["dir"]), (&json!("a.txt"), &json!(3), &json!(true)));
        assert!((5.0..6.0).contains(&news["age"].as_f64().unwrap()));
        fs::remove_file(dir.path().join("a.txt")).unwrap();
        assert!(copy.describe().is_err());
    }

    #[test]
    fn nothing_else_can_be_read() {
        let dir = TempDir::new();
        let (root, top) = (dir.path(), dir.path().join("top"));
        fs::create_dir_all(top.join("deep/empty")).unwrap();
        fs::write(root.join("outside"), "no").unwrap();
        fs::write(top.join("a.txt"), "a").unwrap();
        fs::write(top.join("deep/ü"), "ü").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", top.join("link")).unwrap();
        std::os::unix::fs::symlink("..", top.join("up")).unwrap();
        for bad in ["../outside", "/etc/passwd", "deep/../../outside", "link", "up/outside", "deep", "", "a.txt/x", "a\0b", "a//b", "none"] {
            assert_eq!(open_inside(&top, bad).unwrap_err().kind(), io::ErrorKind::NotFound, "{bad}");
        }
        let read = |inner| {
            let mut out = String::new();
            open_inside(&top, inner).unwrap().read_to_string(&mut out).unwrap();
            out
        };
        assert_eq!((read("a.txt").as_str(), read("deep/ü").as_str()), ("a", "ü"));
        assert!(open_inside(&top.join("a.txt"), "").is_ok());
        let names: Vec<String> = list_inside(&top).unwrap().into_iter().map(|i| i.path).collect();
        assert_eq!(names, ["a.txt", "deep", "deep/empty", "deep/ü"]);
    }

    #[test]
    fn a_very_deep_folder() {
        let dir = TempDir::new();
        fs::create_dir_all(dir.path().join("d/".repeat(1900))).unwrap();
        fs::write(dir.path().join("e"), "x").unwrap();
        let list = list_inside(dir.path()).unwrap();
        assert_eq!((list.len(), list[1899].path.len(), &list[1900].path[..]), (1901, 1900 * 2 - 1, "e"));
    }

    #[test]
    fn names_that_are_no_text() {
        let dir = TempDir::new();
        let folder = dir.path().join(OsStr::from_bytes(b"d\xff"));
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join(OsStr::from_bytes(b"caf\xe9.txt")), "x").unwrap();
        fs::write(folder.join(OsStr::from_bytes(b"caf\xe8.txt")), "y").unwrap();
        let list = list_inside(dir.path()).unwrap();
        assert_eq!(list.iter().map(|i| i.path.as_str()).collect::<Vec<_>>(), ["d\u{fffd}", "d\u{fffd}/caf\u{fffd}.txt"]);
        assert!(open_inside(dir.path(), &list[1].path).is_ok());
    }

    #[test]
    fn the_shelf() {
        let dir = TempDir::new();
        let shelf = Shelf::new(&dir.path().join("shelf"));
        fs::create_dir_all(dir.path().join("shelf/0009")).unwrap();
        shelf.clear();
        let boxes: Vec<PathBuf> = (0..5).map(|_| shelf.new_box().unwrap()).collect();
        // The sharing starts once more: what is on the clipboard stays
        shelf.clear();
        shelf.prune();
        assert_eq!(boxes.iter().map(|b| b.exists()).collect::<Vec<_>>(), [false, false, true, true, true]);
        assert!(shelf.room(1) && !shelf.room(u64::MAX));
        // The number gets a digit more
        shelf.boxes.store(9997, Ordering::Relaxed);
        let boxes: Vec<PathBuf> = (0..4).map(|_| shelf.new_box().unwrap()).collect();
        shelf.prune();
        assert_eq!(boxes.iter().map(|b| b.exists()).collect::<Vec<_>>(), [false, true, true, true]);
    }
}
