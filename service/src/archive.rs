// SPDX-License-Identifier: GPL-2.0-only
//! The archive files travel in: POSIX odc ("070707") CPIO, packed as gzip or DVZip.
//!
//! DVZip is the CPIO stream cut into frames, each a 4-byte big-endian word and that many bytes. With
//! bit 31 set the frame is stored as it is; otherwise it is zlib. SVR4 "newc" CPIO (070701/070702),
//! bare zlib and no packing at all are read too.
//!
//! What comes from another device is not trusted: no path leaves the folder, links and special files
//! are not made, nothing that exists is overwritten, and the size and the free space have limits.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use serde_json::Value;

use crate::names;
use crate::util::{Lock, hex, unix_time};
use crate::{Error, Result};

const ODC_MAGIC: &[u8; 6] = b"070707";
const ODC_HEADER: usize = 76;
/// The header's 11 octal digits: 8 GiB - 1
pub const ODC_MAX_FILE: u64 = 0o77777777777;
const NEWC_HEADER: usize = 110;
const TRAILER: &str = "TRAILER!!!";
pub const MAX_EXTRACT: u64 = 64 << 30;
/// Room left on the disk after a transfer (or 5 % of a small disk): a full system disk takes the
/// desktop down with it.
const DISK_RESERVE: u64 = 1 << 30;
/// The disk is asked about its free space for every file this big,
const BIG_FILE: u64 = 1 << 20;
/// and after so many bytes, whatever they were
const LOOK_AGAIN: u64 = 16 << 20;
/// What a file or folder takes on the disk even if it is empty
const SMALLEST: u64 = 4 << 10;
/// Of the 255 bytes Linux allows: room for the "-2" a taken name gets
const MAX_NAME_BYTES: usize = 240;
/// Bytes of the archive in one frame
pub const BLOCK: usize = 0x20000;
const STORED: u32 = 0x8000_0000;
const MAX_FRAME: u32 = 64 << 20;

/// Taking a free name and making the file belong together
static NAMES: Mutex<()> = Mutex::new(());

const UTIS: &[(&str, &str)] = &[
    ("jpg", "public.jpeg"), ("jpeg", "public.jpeg"), ("png", "public.png"), ("gif", "com.compuserve.gif"),
    ("webp", "org.webmproject.webp"), ("heic", "public.heic"), ("svg", "public.svg-image"),
    ("pdf", "com.adobe.pdf"), ("txt", "public.plain-text"), ("md", "net.daringfireball.markdown"),
    ("json", "public.json"), ("xml", "public.xml"), ("html", "public.html"), ("htm", "public.html"),
    ("csv", "public.comma-separated-values-text"), ("mp3", "public.mp3"),
    ("wav", "com.microsoft.waveform-audio"), ("m4a", "public.mpeg-4-audio"), ("flac", "org.xiph.flac"),
    ("mp4", "public.mpeg-4"), ("mov", "com.apple.quicktime-movie"), ("mkv", "org.matroska.mkv"),
    ("zip", "public.zip-archive"), ("tar", "public.tar-archive"), ("gz", "org.gnu.gnu-zip-archive"),
    ("py", "public.python-script"), ("c", "public.c-source"), ("h", "public.c-header"),
    ("sh", "public.shell-script"),
];

/// Apple's type for a file or folder of that name, as the request says it
fn uti(name: &str, dir: bool) -> &'static str {
    if dir {
        return "public.folder";
    }
    let ending = split_ending(name).1.trim_start_matches('.').to_ascii_lowercase();
    UTIS.iter().find(|(e, _)| *e == ending).map_or("public.data", |(_, uti)| uti)
}

/// "a.tar.gz" as ("a.tar", ".gz"); ".profile" has no ending
pub(crate) fn split_ending(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i) if !name[..i].trim_start_matches('.').is_empty() => name.split_at(i),
        _ => (name, ""),
    }
}

// ------------------------------------------------------------------------------------ sending

/// Files and folders to send, each folder before what is in it.
///
/// A file may be open already, and then nobody looks at its name again: we may run as root, and it is the user
/// who said what to send. Whoever may open a file and hand it to us may send it.
#[derive(Default)]
pub struct Bundle {
    members: Vec<Member>,
    /// Those at the top, in lower case: a Mac does not tell "A" from "a"
    names: HashSet<String>,
}

struct Member {
    /// The parts of its path with "/" between them
    name: String,
    source: Source,
    size: u64,
    mode: u32,
    mtime: u64,
}

enum Source {
    Folder,
    /// Opened when its turn comes
    Path(PathBuf),
    Open(File),
    Made(Vec<u8>),
}

/// How a file gets into a bundle
type Take = fn(&Path, fs::Metadata) -> std::io::Result<(Source, fs::Metadata)>;

fn wrong(path: &Path) -> impl Fn(std::io::Error) -> Error {
    let path = path.display().to_string();
    move |e| Error::bad(format!("{path}: {}", Error::Io(std::io::Error::new(e.kind(), e.to_string()))))
}

/// In seconds since 1970
fn changed(st: &fs::Metadata) -> u64 {
    st.modified().ok().and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs())
}

/// What the request says about one of them
pub struct Top<'a> {
    pub name: &'a str,
    pub uti: &'static str,
    pub dir: bool,
}

impl Bundle {
    /// What lies at these paths. Links in a folder are left out. Files are opened when their turn comes.
    pub fn from_paths<P: AsRef<Path>>(paths: &[P]) -> Result<Bundle> {
        Bundle::gather(paths, |path, st| Ok((Source::Path(path.into()), st)))
    }

    /// The same, but the files are open when this returns: somebody else than the caller is to read them.
    pub fn opened<P: AsRef<Path>>(paths: &[P]) -> Result<Bundle> {
        Bundle::gather(paths, |path, _| {
            let file = File::open(path)?;
            let st = file.metadata()?; // of this one, whatever has that name by now
            if st.is_file() { Ok((Source::Open(file), st)) } else { Err(std::io::ErrorKind::InvalidInput.into()) }
        })
    }

    fn gather<P: AsRef<Path>>(paths: &[P], take: Take) -> Result<Bundle> {
        let mut all = Bundle::default();
        for path in paths {
            let path = path.as_ref();
            let st = fs::metadata(path).map_err(wrong(path))?;
            let name = match path.file_name() {
                Some(n) => n.to_string_lossy().into_owned(),
                None => path.canonicalize().ok().and_then(|p| Some(p.file_name()?.to_string_lossy().into_owned()))
                    .unwrap_or_else(|| "Files".into()),
            };
            let name = all.free_name(&name, st.is_dir());
            if st.is_dir() {
                all.folder(&name, changed(&st));
                all.walk(path, &name, take)?;
            } else if st.is_file() {
                let (source, st) = take(path, st).map_err(wrong(path))?;
                all.add(name, source, &st)?;
            } else {
                return Err(Error::bad(format!("{name} is neither a file nor a folder")));
            }
        }
        Ok(all)
    }

    fn walk(&mut self, dir: &Path, name: &str, take: Take) -> Result<()> {
        let mut entries: Vec<_> = fs::read_dir(dir).and_then(Iterator::collect).map_err(wrong(dir))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let st = entry.metadata().map_err(wrong(&path))?; // of a link itself
            let name = format!("{name}/{}", entry.file_name().to_string_lossy());
            if st.is_dir() {
                self.folder(&name, changed(&st));
                self.walk(&path, &name, take)?;
            } else if st.is_file() {
                let (source, st) = take(&path, st).map_err(wrong(&path))?;
                self.add(name, source, &st)?;
            }
        }
        Ok(())
    }

    /// One file that is nowhere on the disk
    pub fn made(name: &str, data: Vec<u8>) -> Bundle {
        let file = Member { name: name.into(), size: data.len() as u64, source: Source::Made(data), mode: 0o100644, mtime: unix_time() as u64 };
        Bundle { members: vec![file], names: HashSet::from([name.to_lowercase()]) }
    }

    /// The name something gets at the top: "a/x.jpg" and "b/x.jpg" sent together become "x.jpg" and "x 2.jpg", or
    /// the second would replace the first at the receiver.
    pub fn free_name(&mut self, name: &str, dir: bool) -> String {
        let (stem, ending) = if dir { (name, "") } else { split_ending(name) };
        let mut free = name.to_string();
        let mut n = 2;
        while !self.names.insert(free.to_lowercase()) {
            free = format!("{stem} {n}{ending}");
            n += 1;
        }
        free
    }

    pub fn add_folder(&mut self, name: &str) {
        self.folder(name, unix_time() as u64);
    }

    fn folder(&mut self, name: &str, mtime: u64) {
        self.members.push(Member { name: name.into(), source: Source::Folder, size: 0, mode: 0o040755, mtime });
    }

    /// A file that is open. `name` is its path in what is sent.
    pub fn add_file(&mut self, name: &str, file: File) -> Result<()> {
        let st = match file.metadata() {
            // On a mount that is only for its user root may not ask, but it may read what the user opened
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let size = (&file).seek(SeekFrom::End(0))?;
                return self.put(Member { name: name.into(), source: Source::Open(file), size, mode: 0o100644, mtime: unix_time() as u64 });
            }
            st => st?,
        };
        if !st.is_file() {
            return Err(Error::bad(format!("{name} is not a regular file")));
        }
        self.add(name.into(), Source::Open(file), &st)
    }

    fn add(&mut self, name: String, source: Source, st: &fs::Metadata) -> Result<()> {
        #[cfg(unix)]
        let mode = std::os::unix::fs::MetadataExt::mode(st) & 0o777;
        #[cfg(not(unix))]
        let mode = 0;
        let mode = 0o100000 | if mode == 0 { 0o644 } else { mode };
        self.put(Member { name, source, size: st.len(), mode, mtime: changed(st) })
    }

    /// An error, before the other device is asked for anything, if it cannot be sent: the size field ends at 8 GiB,
    /// and it would wrap without a word.
    fn put(&mut self, m: Member) -> Result<()> {
        if m.size > ODC_MAX_FILE {
            let name = m.name.rsplit('/').next().unwrap_or_default();
            return Err(Error::bad(format!("{name} is larger than 8 GiB, the most the transfer format can carry")));
        }
        self.members.push(m);
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// All bytes of the files
    pub fn total(&self) -> u64 {
        self.members.iter().map(|m| m.size).sum()
    }

    /// Those the user chose, without what is in the folders
    pub fn tops(&self) -> impl Iterator<Item = Top<'_>> {
        self.members.iter().filter(|m| !m.name.contains('/')).map(|m| {
            let dir = matches!(m.source, Source::Folder);
            Top { name: &m.name, uti: uti(&m.name, dir), dir }
        })
    }

    pub fn names(&self) -> Vec<String> {
        self.tops().map(|t| t.name.into()).collect()
    }
}

fn odc_member(name: &str, ino: usize, mode: u32, mtime: u64, size: u64) -> Vec<u8> {
    let nlink = if mode & 0o170000 == 0o040000 { 2 } else { 1 };
    let mut out = format!(
        "070707{:06o}{:06o}{:06o}{:06o}{:06o}{nlink:06o}{:06o}{:011o}{:06o}{:011o}{name}",
        0, ino & 0o777777, mode & 0o777777, 0, 0, 0, mtime & ODC_MAX_FILE, name.len() + 1, size,
    ).into_bytes();
    out.push(0);
    out
}

/// The archive, read from the disk as it goes: any size needs the same little memory.
struct CpioReader<'a> {
    members: std::slice::Iter<'a, Member>,
    ino: usize,
    head: Vec<u8>,
    at: usize,
    file: Option<Body<'a>>,
    ended: bool,
}

/// The file whose turn it is
struct Body<'a> {
    member: &'a Member,
    /// Opened by us
    file: Option<File>,
    done: u64,
}

impl Body<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let want = buf.len().min(usize::try_from(self.member.size - self.done).unwrap_or(usize::MAX));
        let buf = &mut buf[..want];
        let n = match (&self.member.source, &self.file) {
            (Source::Made(data), _) => (&data[self.done as usize..]).read(buf)?,
            // Not from where the last one stopped: it may be sent twice, or its owner reads on in it
            (Source::Open(file), _) | (_, Some(file)) => read_at(file, buf, self.done)?,
            _ => 0,
        };
        if n == 0 {
            let text = format!("{} became shorter while it was sent", self.member.name);
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, text));
        }
        self.done += n as u64;
        Ok(n)
    }
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], at: u64) -> std::io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buf, at)
}

#[cfg(windows)]
fn read_at(file: &File, buf: &mut [u8], at: u64) -> std::io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buf, at)
}

impl CpioReader<'_> {
    fn next_member(&mut self) -> std::io::Result<()> {
        self.at = 0;
        let Some(member) = self.members.next() else {
            self.head = if self.ended { Vec::new() } else { odc_member(TRAILER, 0, 0, 0, 0) };
            self.ended = true;
            return Ok(());
        };
        self.ino += 1;
        self.head = odc_member(&format!("./{}", member.name), self.ino, member.mode, member.mtime, member.size);
        if member.size > 0 {
            let file = if let Source::Path(path) = &member.source { Some(File::open(path)?) } else { None };
            self.file = Some(Body { member, file, done: 0 });
        }
        Ok(())
    }
}

impl Read for CpioReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.at < self.head.len() {
                let n = buf.len().min(self.head.len() - self.at);
                buf[..n].copy_from_slice(&self.head[self.at..self.at + n]);
                self.at += n;
                return Ok(n);
            }
            if let Some(file) = &mut self.file {
                let n = file.read(buf)?;
                if file.done == file.member.size {
                    self.file = None;
                }
                return Ok(n);
            }
            if self.ended {
                return Ok(0);
            }
            self.next_member()?;
        }
    }
}

/// Fill `buf` as far as the reader goes
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        match r.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Turns blocks of the archive into frames, and spends the processor only where it pays: a 4 KiB sample
/// decides whether a block is worth packing (photos and video are not), and the level follows the
/// link: 1 while packing is what holds the transfer back, 6 while the link is.
struct Packer {
    z: [Compress; 2],
    scratch: Vec<u8>,
    slow: bool,
    busy: Duration,
    wait: Duration,
    blocks: u32,
}

impl Packer {
    const SAMPLE: usize = 4096;

    fn new() -> Self {
        Packer {
            z: [Compress::new(Compression::new(1), true), Compress::new(Compression::new(6), true)],
            scratch: vec![0; BLOCK], slow: false, busy: Duration::ZERO, wait: Duration::ZERO, blocks: 0,
        }
    }

    /// The packed form in `scratch`, or None if it would not be shorter than `limit`
    fn pack(&mut self, data: &[u8], limit: usize) -> Option<usize> {
        let z = &mut self.z[self.slow as usize];
        z.reset();
        let limit = limit.min(self.scratch.len());
        match z.compress(data, &mut self.scratch[..limit], FlushCompress::Finish) {
            Ok(Status::StreamEnd) => Some(z.total_out() as usize),
            _ => None,
        }
    }

    fn worth_it(&mut self, block: &[u8]) -> bool {
        if block.len() <= 4 * Self::SAMPLE {
            return true;
        }
        let mid = block.len() / 2;
        let slow = std::mem::take(&mut self.slow);
        // The middle, and the end: a block can start with one file's text and end in a photo
        let yes = self.pack(&block[mid..mid + Self::SAMPLE], Self::SAMPLE * 94 / 100).is_some()
            || self.pack(&block[block.len() - Self::SAMPLE..], Self::SAMPLE * 94 / 100).is_some();
        self.slow = slow;
        yes
    }

    fn frame(&mut self, block: &[u8], out: &mut Vec<u8>) {
        let start = Instant::now();
        let packed = if self.worth_it(block) { self.pack(block, block.len() - 1) } else { None };
        out.clear();
        match packed {
            Some(n) => {
                out.extend_from_slice(&(n as u32).to_be_bytes());
                out.extend_from_slice(&self.scratch[..n]);
            }
            None => {
                out.extend_from_slice(&(block.len() as u32 | STORED).to_be_bytes());
                out.extend_from_slice(block);
            }
        }
        self.busy += start.elapsed();
    }

    /// How long the last frame took to go out; every 16 frames this picks the next level.
    fn waited(&mut self, time: Duration) {
        self.wait += time;
        self.blocks += 1;
        if self.blocks < 16 {
            return;
        }
        // Level 6 takes about three times as long as level 1, so it must fit in the wait
        if !self.slow && self.wait > 4 * self.busy {
            self.slow = true;
        } else if self.slow && self.wait < self.busy {
            self.slow = false;
        }
        (self.busy, self.wait, self.blocks) = (Duration::ZERO, Duration::ZERO, 0);
    }
}

/// The archive as DVZip frames
pub struct Frames<'a> {
    cpio: CpioReader<'a>,
    packer: Packer,
    block: Vec<u8>,
    out: Vec<u8>,
    given: Option<Instant>,
}

impl<'a> Frames<'a> {
    pub fn new(files: &'a Bundle) -> Self {
        let cpio = CpioReader { members: files.members.iter(), ino: 0, head: Vec::new(), at: 0, file: None, ended: false };
        Frames { cpio, packer: Packer::new(), block: vec![0; BLOCK], out: Vec::with_capacity(BLOCK + 4), given: None }
    }

    /// The next frame, and how many bytes of the archive are in it: what a progress bar counts. The
    /// time until the call after this one is taken as the time the frame needed to go out.
    pub fn next_frame(&mut self) -> Result<Option<(&[u8], usize)>> {
        if let Some(given) = self.given.take() {
            self.packer.waited(given.elapsed());
        }
        let n = read_full(&mut self.cpio, &mut self.block)?;
        if n == 0 {
            return Ok(None);
        }
        self.packer.frame(&self.block[..n], &mut self.out);
        self.given = Some(Instant::now());
        Ok(Some((&self.out, n)))
    }
}

// ---------------------------------------------------------------------------------- receiving

/// Folders an iPhone wraps shared files in (seen in the FileBomPath of its request:
/// "./NSIRD_AirDrop_<6 characters>/<file>", and one "PHMediaFormatConversionRequest-<UUID>" per photo).
/// The files are kept, the folder is not. `ask_wrapper_dirs` finds others by what the request says.
fn sender_wrapper(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("NSIRD_") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    name.strip_prefix("PHMediaFormatConversionRequest-")
        .is_some_and(|id| id.len() == 36 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
}

/// The parts of an archive member's path; None for the folder itself.
fn safe_parts(raw: &str) -> Result<Option<Vec<&str>>> {
    let mut name = raw.trim_matches('\0');
    if matches!(name, "" | "." | "./") {
        return Ok(None);
    }
    while let Some(rest) = name.strip_prefix("./") {
        name = rest;
    }
    if name.is_empty() || name.starts_with('/') {
        return Err(Error::bad(format!("unsafe archive path: {raw:?}")));
    }
    let parts: Vec<&str> = name.split('/').filter(|p| !matches!(*p, "" | ".")).collect();
    if parts.is_empty() || parts.contains(&"..") {
        return Err(Error::bad(format!("path traversal rejected: {raw:?}")));
    }
    Ok(Some(parts))
}

/// Shorten a name Linux cannot store. A Mac or iPhone counts 255 characters, Linux 255 bytes, so a long
/// Cyrillic, Chinese or emoji name does not fit; the ending stays.
pub fn fit_name(name: &str) -> String {
    if name.len() <= MAX_NAME_BYTES {
        return name.into();
    }
    let (mut stem, mut ending) = match name.rfind('.') {
        Some(i) => name.split_at(i),
        None => (name, ""),
    };
    if stem.is_empty() || ending.len() > 32 {
        (stem, ending) = (name, "");
    }
    let mut end = (MAX_NAME_BYTES - ending.len()).min(stem.len());
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{ending}", stem[..end].trim_end())
}

fn taken(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// `name` in `dir`, or "name-1", "name-2"… if there is something by that name already.
pub fn free_name(dir: &Path, name: &str) -> Result<PathBuf> {
    let target = dir.join(name);
    if !taken(&target) {
        return Ok(target);
    }
    let (stem, ending) = split_ending(name);
    (1..10000).map(|n| dir.join(format!("{stem}-{n}{ending}"))).find(|p| !taken(p))
        .ok_or_else(|| Error::bad(format!("too many files are called {name}")))
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

/// Folders of a request's files that exist only to hold one shared file.
///
/// The request names a file "IMG_1.JPG" with the FileBomPath "./<folder>/IMG_1.JPG": the user shared the
/// file, not the folder, so the folder is not kept. A folder that was itself shared is an entry of
/// its own (FileIsDirectory, "./<folder>") or holds several files, and is.
pub fn ask_wrapper_dirs(files: &[Value]) -> HashSet<String> {
    let mut holds: HashMap<&str, u32> = HashMap::new();
    let mut shared = HashSet::new();
    for f in files {
        let parts: Vec<&str> = text(f, "FileBomPath").split('/').filter(|p| !matches!(*p, "" | ".")).collect();
        if parts.is_empty() || parts.contains(&"..") {
            continue;
        }
        if f["FileIsDirectory"].as_bool() == Some(true) {
            shared.insert(parts[0]);
        } else if parts.len() == 2 && parts[1] == text(f, "FileName") {
            *holds.entry(parts[0]).or_default() += 1;
        } else if parts.len() > 1 {
            shared.insert(parts[0]);
        }
    }
    holds.into_iter().filter(|(d, n)| *n == 1 && !shared.contains(d)).map(|(d, _)| d.to_string()).collect()
}

/// The most an upload may unpack to. Most senders do not say how big their files are; one that does for
/// every file is held to it, with plenty of room for what it converts on the way.
pub fn ask_size_limit(files: &[Value]) -> u64 {
    let mut total = 0u64;
    for f in files {
        match f["FileSize"].as_u64() {
            Some(n) if n > 0 && f["FileIsDirectory"].as_bool() != Some(true) => total = total.saturating_add(n),
            _ => return MAX_EXTRACT,
        }
    }
    if total == 0 { MAX_EXTRACT } else { MAX_EXTRACT.min(total.saturating_mul(2).saturating_add(256 << 20)) }
}

/// Move a whole upload out of the folder it was unpacked in, and return where its files are now.
pub fn settle(part: &Path, files: &[PathBuf], dest: &Path) -> Result<Vec<PathBuf>> {
    let mut tops: Vec<PathBuf> = fs::read_dir(part)?.map(|e| Ok(e?.path())).collect::<Result<_>>()?;
    tops.sort();
    let (mut now, mut places) = (Vec::new(), HashMap::new());
    for top in tops {
        let name = top.file_name().unwrap_or_default();
        let _names = NAMES.hold();
        let to = free_name(dest, &name.to_string_lossy())?;
        fs::rename(&top, &to)?;
        places.insert(name.to_owned(), now.len());
        now.push((top, to, false));
    }
    fs::remove_dir(part)?;
    let mut out = Vec::new();
    for f in files {
        let top = f.strip_prefix(part).ok().and_then(|inside| inside.iter().next());
        if let Some(&place) = top.and_then(|name| places.get(name)) {
            let (top, to, used) = &mut now[place];
            let rest = f.strip_prefix(&*top).unwrap_or(Path::new(""));
            out.push(if rest.as_os_str().is_empty() { to.clone() } else { to.join(rest) });
            *used = true;
        }
    }
    out.extend(now.into_iter().filter(|(.., used)| !used).map(|(_, to, _)| to)); // folders with no file in them
    Ok(out)
}

/// RFC 1950: deflate, a window of up to 32 KiB, the check bits right, no dictionary
fn is_zlib(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] & 15 == 8 && b[0] >> 4 <= 7 && b[1] & 0x20 == 0 && u16::from_be_bytes([b[0], b[1]]) % 31 == 0
}

fn is_cpio(head: &[u8]) -> bool {
    head.starts_with(ODC_MAGIC) || head.starts_with(b"070701") || head.starts_with(b"070702")
}

/// One or more zlib streams back to back, in pieces of any size: a stream may end inside a piece (the
/// rest starts the next stream) or run over several.
struct Inflate {
    z: Decompress,
    running: bool,
    pending: Vec<u8>,
}

impl Inflate {
    fn new() -> Self {
        Inflate { z: Decompress::new(true), running: false, pending: Vec::new() }
    }

    fn feed(&mut self, data: &[u8], buf: &mut [u8], out: &mut dyn FnMut(&[u8]) -> Result<bool>) -> Result<()> {
        let joined;
        let mut data = data;
        if !self.pending.is_empty() {
            joined = [&std::mem::take(&mut self.pending)[..], data].concat();
            data = &joined;
        }
        while !data.is_empty() {
            if !self.running {
                if data.len() < 2 {
                    self.pending = data.to_vec();
                    return Ok(());
                }
                if !is_zlib(data) {
                    return Err(Error::bad(format!("no zlib header where a stream starts: {}", hex(&data[..data.len().min(4)]))));
                }
                self.z.reset(true);
                self.running = true;
            }
            let (used, ended, whole) = inflate(&mut self.z, data, buf, out)?;
            data = &data[used..];
            self.running = !ended;
            if whole {
                return Ok(());
            }
        }
        Ok(())
    }
}

/// Everything `data` holds, through `out` in pieces. Returns the bytes used, whether the stream ended,
/// and whether `out` wants no more. What comes after that, the checksum too, does not count: whether it
/// is here already depends on how the network cut the body.
fn inflate(z: &mut Decompress, data: &[u8], buf: &mut [u8],
           out: &mut dyn FnMut(&[u8]) -> Result<bool>) -> Result<(usize, bool, bool)> {
    let mut at = 0;
    loop {
        let (before_in, before_out) = (z.total_in(), z.total_out());
        let status = z.decompress(&data[at..], buf, FlushDecompress::None);
        at += (z.total_in() - before_in) as usize;
        let n = (z.total_out() - before_out) as usize;
        let whole = n > 0 && out(&buf[..n])?;
        let status = match status {
            Ok(status) => status,
            Err(_) if whole => return Ok((at, true, true)),
            Err(e) => return Err(Error::bad(format!("the archive is damaged: {e}"))),
        };
        if whole {
            return Ok((at, status == Status::StreamEnd, true));
        }
        if status == Status::StreamEnd {
            return Ok((at, true, false));
        }
        if at == data.len() && n < buf.len() {
            return Ok((at, false, false));
        }
        if n == 0 && at < data.len() && z.total_in() == before_in {
            return Err(Error::bad("the archive is damaged"));
        }
    }
}

enum Coding {
    /// Not known yet: the first bytes
    Probe(Vec<u8>),
    Plain,
    /// One stream (gzip, zlib or bare deflate), and whether it has ended: nothing after it counts
    One(Box<Decompress>, bool),
    /// Any number of zlib streams, one after the other
    Zlib(Box<Inflate>),
    DvZip(Box<DvZip>),
}

struct DvZip {
    word: Vec<u8>,
    left: usize,
    stored: bool,
    ended: bool,
    z: Inflate,
}

enum State {
    Header(Vec<u8>),
    Name(Vec<u8>, usize),
    Skip(u64, bool), // padding; true: the data of the member comes after it
    Data(u64),
}

/// Unpacks an archive while it comes in, with little memory, and knows the moment it is whole: some
/// senders never send the end of the body.
pub struct Extractor {
    outer: Option<Coding>,
    inner: Coding,
    buf: Vec<u8>,
    pub wire_bytes: u64,
    cpio: Cpio,
}

struct Cpio {
    dest: PathBuf,
    max_total: u64,
    wrappers: HashSet<String>,
    state: State,
    mode: u32,
    mtime: u64,
    size: u64,
    /// SVR4 members fill up their names and data to 4 bytes, odc ones do not
    newc: bool,
    current: Option<(BufWriter<File>, PathBuf)>,
    complete: bool,
    extracted: u64,
    files: Vec<PathBuf>,
    made_files: Vec<PathBuf>,
    made_dirs: Vec<PathBuf>,
    dir_times: Vec<(PathBuf, u64)>,
    /// Where each folder went, by its name in the archive
    remap: HashMap<String, PathBuf>,
    links: u32,
    /// The most bytes that can be saved where they go in the end
    room: u64,
    /// Bytes written since the disk was asked about its free space
    unchecked: u64,
    disk_space: fn(&Path) -> Result<(u64, u64)>,
}

impl Extractor {
    pub fn new(dest: &Path, content_encoding: &str, max_total: u64, wrappers: HashSet<String>) -> Result<Self> {
        fs::create_dir_all(dest)?;
        let dest = dest.canonicalize()?;
        let outer = match content_encoding.trim().to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => Some(Coding::One(Box::new(Decompress::new_gzip(15)), false)),
            "deflate" => Some(Coding::Probe(Vec::new())),
            _ => None,
        };
        Ok(Extractor {
            outer, inner: Coding::Probe(Vec::new()), buf: vec![0; 1 << 16], wire_bytes: 0,
            cpio: Cpio {
                dest, max_total, wrappers, state: State::Header(Vec::new()), mode: 0, mtime: 0, size: 0,
                newc: false, current: None, complete: false, extracted: 0, files: Vec::new(), made_files: Vec::new(),
                made_dirs: Vec::new(), dir_times: Vec::new(), remap: HashMap::new(), links: 0,
                room: u64::MAX, unchecked: 0, disk_space,
            },
        })
    }

    /// The files go on to another place, which has room for so many bytes.
    pub fn set_room(&mut self, bytes: u64) {
        self.cpio.room = bytes;
    }

    pub fn complete(&self) -> bool {
        self.cpio.complete
    }

    /// Bytes of the files so far, which is what the request's total counts too
    pub fn extracted_bytes(&self) -> u64 {
        self.cpio.extracted
    }

    /// The next bytes of the body. True once the archive is whole.
    pub fn feed(&mut self, data: &[u8]) -> Result<bool> {
        if data.is_empty() || self.cpio.complete {
            return Ok(self.cpio.complete);
        }
        self.wire_bytes += data.len() as u64;
        let Some(outer) = &mut self.outer else {
            Self::feed_inner(&mut self.inner, &mut self.buf, &mut self.cpio, data)?;
            return Ok(self.cpio.complete);
        };
        let first;
        let mut data = data;
        if let Coding::Probe(head) = outer {
            head.extend_from_slice(data);
            if head.len() < 2 {
                return Ok(false);
            }
            first = std::mem::take(head);
            data = &first;
            *outer = Coding::One(Box::new(Decompress::new(is_zlib(data))), false);
        }
        let (inner, cpio) = (&mut self.inner, &mut self.cpio);
        let mut inner_buf = vec![0; 1 << 16];
        let mut next = |piece: &[u8]| {
            Self::feed_inner(inner, &mut inner_buf, cpio, piece)?;
            Ok(cpio.complete)
        };
        if let Coding::One(z, ended) = outer && !*ended {
            *ended = inflate(z, data, &mut self.buf, &mut next)?.1;
        }
        Ok(self.cpio.complete)
    }

    fn feed_inner(inner: &mut Coding, buf: &mut [u8], cpio: &mut Cpio, data: &[u8]) -> Result<()> {
        let first;
        let mut data = data;
        if let Coding::Probe(head) = inner {
            head.extend_from_slice(data);
            if head.len() < 6 {
                return Ok(());
            }
            first = std::mem::take(head);
            data = &first;
            *inner = Self::recognize(data);
        }
        let mut next = |piece: &[u8]| {
            cpio.feed(piece)?;
            Ok(cpio.complete)
        };
        match inner {
            Coding::One(_, true) => Ok(()),
            Coding::One(z, ended) => {
                *ended = inflate(z, data, buf, &mut next)?.1;
                Ok(())
            }
            Coding::Zlib(z) => z.feed(data, buf, &mut next),
            Coding::DvZip(z) => z.feed(data, buf, &mut next),
            _ => cpio.feed(data),
        }
    }

    fn recognize(head: &[u8]) -> Coding {
        let word = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        let len = word & !STORED;
        if head.starts_with(b"\x1f\x8b") {
            Coding::One(Box::new(Decompress::new_gzip(15)), false)
        } else if is_cpio(head) {
            Coding::Plain
        } else if len > 0 && len <= MAX_FRAME && (word & STORED != 0 || is_zlib(&head[4..6])) {
            Coding::DvZip(Box::new(DvZip { word: Vec::new(), left: 0, stored: false, ended: false, z: Inflate::new() }))
        } else if is_zlib(head) {
            Coding::Zlib(Box::new(Inflate::new()))
        } else {
            Coding::Plain
        }
    }

    /// The body has ended: where the files are, or an error if the archive is not whole.
    pub fn finish(&mut self) -> Result<Vec<PathBuf>> {
        if !self.cpio.complete {
            if let Coding::Probe(head) = &mut self.inner {
                let head = std::mem::take(head); // too short to be anything else
                self.cpio.feed(&head)?;
            }
            if let Coding::DvZip(z) = &self.inner && z.left > 0 {
                return Err(Error::bad(format!("truncated DVZip frame ({} bytes left)", z.left)));
            }
        }
        self.cpio.finish()
    }

    /// Failed or cancelled: remove everything this archive left behind.
    pub fn abort(&mut self) {
        self.cpio.abort();
        self.inner = Coding::Plain;
    }
}

impl DvZip {
    fn feed(&mut self, mut data: &[u8], buf: &mut [u8], out: &mut dyn FnMut(&[u8]) -> Result<bool>) -> Result<()> {
        while !data.is_empty() && !self.ended {
            if self.left == 0 {
                let take = data.len().min(4 - self.word.len());
                self.word.extend_from_slice(&data[..take]);
                data = &data[take..];
                if self.word.len() < 4 {
                    return Ok(());
                }
                let word = u32::from_be_bytes([self.word[0], self.word[1], self.word[2], self.word[3]]);
                self.word.clear();
                self.stored = word & STORED != 0;
                self.left = (word & !STORED) as usize;
                self.ended = self.left == 0; // a zero length ends the sequence
                if self.stored {
                    self.z = Inflate::new();
                }
                continue;
            }
            let (piece, rest) = data.split_at(data.len().min(self.left));
            self.left -= piece.len();
            data = rest;
            if self.stored {
                if out(piece)? {
                    return Ok(());
                }
            } else {
                self.z.feed(piece, buf, out)?;
            }
        }
        Ok(())
    }
}

/// A number in the header, in base 8 or 16
fn field(header: &[u8], from: usize, to: usize, base: u32) -> Result<u64> {
    std::str::from_utf8(&header[from..to]).ok().filter(|t| !t.starts_with('+'))
        .and_then(|t| u64::from_str_radix(t, base).ok())
        .ok_or_else(|| Error::bad("the archive is damaged: a number in it is none"))
}

impl Cpio {
    fn feed(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() && !self.complete {
            match &mut self.state {
                State::Data(left) => {
                    let (piece, rest) = data.split_at(data.len().min(usize::try_from(*left).unwrap_or(usize::MAX)));
                    data = rest;
                    *left -= piece.len() as u64;
                    let left = *left;
                    if let Some((file, _)) = &mut self.current {
                        file.write_all(piece)?;
                        self.extracted += piece.len() as u64;
                        self.unchecked += piece.len() as u64;
                        if self.unchecked >= LOOK_AGAIN {
                            self.check_space(left)?;
                        }
                    }
                    if left == 0 {
                        self.end_data()?;
                    }
                }
                State::Skip(left, then_data) => {
                    let n = data.len().min(*left as usize);
                    data = &data[n..];
                    *left -= n as u64;
                    if *left == 0 {
                        if *then_data { self.begin_data()? } else { self.state = State::Header(Vec::new()) }
                    }
                }
                State::Header(have) => {
                    if have.len() < 6 {
                        data = Self::more(have, 6, data);
                        if have.len() < 6 {
                            return Ok(());
                        }
                        if !is_cpio(have) {
                            return Err(Error::bad(format!("this is not a CPIO archive: {}", hex(have))));
                        }
                    }
                    let whole = if have.starts_with(ODC_MAGIC) { ODC_HEADER } else { NEWC_HEADER };
                    data = Self::more(have, whole, data);
                    if have.len() == whole {
                        let header = std::mem::take(have);
                        self.header(&header)?;
                    }
                }
                State::Name(have, size) => {
                    let size = *size;
                    data = Self::more(have, size, data);
                    if have.len() == size {
                        let mut raw = std::mem::take(have);
                        while raw.last() == Some(&0) {
                            raw.pop();
                        }
                        let name = String::from_utf8(raw).map_err(|_| Error::bad("a file name in the archive is not UTF-8"))?;
                        if name == TRAILER {
                            self.complete = true;
                            return Ok(());
                        }
                        self.begin_member(&name)?;
                        match self.padding(NEWC_HEADER as u64 + size as u64) {
                            0 => self.begin_data()?,
                            pad => self.state = State::Skip(pad, true),
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn more<'a>(have: &mut Vec<u8>, whole: usize, data: &'a [u8]) -> &'a [u8] {
        let (piece, rest) = data.split_at(data.len().min(whole - have.len()));
        have.extend_from_slice(piece);
        rest
    }

    fn padding(&self, size: u64) -> u64 {
        if self.newc { (4 - size % 4) % 4 } else { 0 }
    }

    fn header(&mut self, h: &[u8]) -> Result<()> {
        let name_size;
        self.newc = !h.starts_with(ODC_MAGIC);
        if !self.newc {
            self.mode = field(h, 18, 24, 8)? as u32;
            self.mtime = field(h, 48, 59, 8)?;
            name_size = field(h, 59, 65, 8)?;
            self.size = field(h, 65, 76, 8)?;
        } else {
            self.mode = field(h, 14, 22, 16)? as u32;
            self.mtime = field(h, 46, 54, 16)?;
            self.size = field(h, 54, 62, 16)?;
            name_size = field(h, 94, 102, 16)?;
        }
        if name_size == 0 || name_size > 4096 {
            return Err(Error::bad(format!("invalid CPIO filename length: {name_size}")));
        }
        if self.extracted.saturating_add(self.size) > self.max_total {
            return Err(Error::bad("archive exceeds maximum allowed extraction size"));
        }
        self.state = State::Name(Vec::new(), name_size as usize);
        Ok(())
    }

    fn begin_member(&mut self, raw: &str) -> Result<()> {
        self.current = None;
        let Some(mut parts) = safe_parts(raw)? else { return Ok(()) };
        if parts[parts.len() - 1].starts_with("._") {
            return Ok(()); // AppleDouble companion (resource fork, extended attributes)
        }
        if sender_wrapper(parts[0]) || self.wrappers.contains(parts[0]) {
            parts.remove(0);
            if parts.is_empty() {
                return Ok(());
            }
        }
        let top = parts[0];
        let parts: Vec<String> = parts.iter()
            .map(|p| if cfg!(windows) { fit_name(&names::windows_name(p)) } else { fit_name(p) }).collect();
        match self.mode & 0o170000 {
            // Could point anywhere here, and we send none either; the rest of the folder is fine
            0o120000 => self.links += 1,
            0o010000 | 0o020000 | 0o060000 => return Err(Error::bad(format!("special file type rejected: {raw:?}"))),
            0o040000 => {
                self.check_space(0)?;
                let folder = self.place(top, &parts, true)?;
                self.make_dirs(&folder)?;
                self.dir_times.push((folder, self.mtime));
            }
            0o100000 | 0 => {
                self.check_space(self.size)?;
                let wanted = self.place(top, &parts, false)?;
                let dir = wanted.parent().unwrap_or(&self.dest).to_path_buf();
                let _names = NAMES.hold();
                self.make_dirs(&dir)?;
                let target = free_name(&dir, &parts[parts.len() - 1])?;
                let file = OpenOptions::new().write(true).create_new(true).open(&target)?;
                self.made_files.push(target.clone());
                self.current = Some((BufWriter::with_capacity(256 << 10, file), target));
            }
            _ => {}
        }
        Ok(())
    }

    /// Where a member goes: a folder whose name is taken becomes "folder-1" for all its files. `top` is the first
    /// part as it came: two long names may be the same once they are cut.
    fn place(&mut self, top: &str, parts: &[String], dir: bool) -> Result<PathBuf> {
        if parts.len() == 1 && !dir {
            return Ok(self.dest.join(&parts[0]));
        }
        let root = match self.remap.get(top) {
            Some(root) => root.clone(),
            None => {
                let _names = NAMES.hold();
                let root = free_name(&self.dest, &parts[0])?;
                self.make_dirs(&root)?;
                self.remap.insert(top.into(), root.clone());
                root
            }
        };
        let path = parts[1..].iter().fold(root, |p, part| p.join(part));
        // We make no links; one that is there anyway must not lead out of the folder
        let mut there = path.as_path();
        while !there.exists() {
            there = there.parent().unwrap_or(&self.dest);
        }
        if !there.canonicalize()?.starts_with(&self.dest) {
            return Err(Error::bad(format!("path escapes destination: {}", parts.join("/"))));
        }
        Ok(path)
    }

    fn make_dirs(&mut self, path: &Path) -> Result<()> {
        let mut missing = Vec::new();
        let mut at = path;
        while at != self.dest && !at.exists() {
            missing.push(at.to_path_buf());
            at = at.parent().unwrap_or(&self.dest);
        }
        for dir in missing.into_iter().rev() {
            match fs::create_dir(&dir) {
                Ok(()) => self.made_dirs.push(dir),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Is there room for so many bytes more?
    fn check_space(&mut self, size: u64) -> Result<()> {
        fits(size, self.room.saturating_sub(self.extracted))?;
        self.unchecked += SMALLEST;
        if size < BIG_FILE && self.unchecked < LOOK_AGAIN {
            return Ok(());
        }
        self.unchecked = 0;
        fits(size.max(1), usable((self.disk_space)(&self.dest)?))
    }

    fn begin_data(&mut self) -> Result<()> {
        if self.size == 0 {
            return self.end_data();
        }
        self.state = State::Data(self.size);
        Ok(())
    }

    fn end_data(&mut self) -> Result<()> {
        if let Some((file, path)) = self.current.take() {
            let file = file.into_inner().map_err(|e| e.into_error())?;
            if let Some(time) = usable_time(self.mtime) {
                let _ = file.set_modified(time); // the date it had on the other device
            }
            self.files.push(path);
        }
        self.state = match self.padding(self.size) {
            0 => State::Header(Vec::new()),
            pad => State::Skip(pad, false),
        };
        Ok(())
    }

    fn finish(&mut self) -> Result<Vec<PathBuf>> {
        if !self.complete {
            return Err(Error::bad("the archive ended too early"));
        }
        for (dir, mtime) in &self.dir_times { // now that nothing more is put into them
            if let (Some(time), Ok(dir)) = (usable_time(*mtime), open_dir(dir)) {
                let _ = dir.set_modified(time);
            }
        }
        if self.links > 0 {
            log::warn!("{} symbolic links in what came were left out", self.links);
        }
        Ok(self.files.clone())
    }

    fn abort(&mut self) {
        self.current = None;
        self.complete = false;
        self.files.clear();
        for f in self.made_files.drain(..) {
            let _ = fs::remove_file(f);
        }
        for d in self.made_dirs.drain(..).rev() {
            let _ = fs::remove_dir(d); // only if empty: someone else's file may be in it by now
        }
    }
}

/// An error if it does not
pub(crate) fn fits(size: u64, room: u64) -> Result<()> {
    if size <= room {
        return Ok(());
    }
    let text = format!("not enough disk space: {:.0} MB are needed, {:.0} MB can be used", size as f64 / 1e6, room as f64 / 1e6);
    Err(std::io::Error::new(std::io::ErrorKind::StorageFull, text).into())
}

/// How much of a disk may be filled, from what `disk_space` says
pub(crate) fn usable((free, all): (u64, u64)) -> u64 {
    free.saturating_sub(DISK_RESERVE.min(all / 20))
}

/// How much may come that is on a disk so many times in the end. A little may also go into what is to stay free: links
/// and contacts arrive as long as there is a place for them.
pub(crate) fn room_on((free, all): (u64, u64), times: u64) -> u64 {
    (usable((free, all)) / times).max((free / times).min(BIG_FILE))
}

/// None for no date at all, or one from a clock that is wrong
fn usable_time(mtime: u64) -> Option<SystemTime> {
    (mtime > 0 && mtime as f64 <= unix_time() + 86400.0).then(|| SystemTime::UNIX_EPOCH + Duration::from_secs(mtime))
}

/// Bytes that are free for us on the disk `path` is on, and its size
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)] // the types differ between systems
pub fn disk_space(path: &Path) -> Result<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::bad("a path with a zero in it"))?;
    // SAFETY: statvfs fills the struct it is given, and the path ends with a zero
    let st = unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        st
    };
    Ok((st.f_bavail as u64 * st.f_frsize as u64, st.f_blocks as u64 * st.f_frsize as u64))
}

#[cfg(windows)]
pub fn disk_space(path: &Path) -> Result<(u64, u64)> {
    let (mut free, mut all) = (0, 0);
    // SAFETY: the path ends with a zero, and both pointers lead to a u64
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(crate::util::wide(path).as_ptr(), &mut free, &mut all, std::ptr::null_mut())
    };
    if ok == 0 { Err(std::io::Error::last_os_error().into()) } else { Ok((free, all)) }
}

/// A folder, to set its date
#[cfg(unix)]
pub(crate) fn open_dir(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

#[cfg(windows)]
pub(crate) fn open_dir(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_ATTRIBUTES};
    OpenOptions::new().access_mode(FILE_WRITE_ATTRIBUTES).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TempDir;

    fn member(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
        let mut out = format!("070707{:06o}{:06o}{mode:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}{name}\0", 0, 0, 0, 0, 1, 0, 0, name.len() + 1, data.len())
            .into_bytes();
        out.extend_from_slice(data);
        out
    }

    fn file(name: &str, data: &[u8]) -> Vec<u8> {
        member(name, 0o100644, data)
    }

    fn unpack(to: &Path) -> Extractor {
        Extractor::new(to, "", MAX_EXTRACT, HashSet::new()).unwrap()
    }

    #[track_caller]
    fn full(result: Result<bool>) {
        let Err(Error::Io(e)) = result else { panic!("there was room") };
        assert_eq!(e.kind(), std::io::ErrorKind::StorageFull);
    }

    #[test]
    fn ten_thousand_files_settle_at_once() {
        let dir = TempDir::new();
        let (part, to) = (dir.path().join("part"), dir.path().join("in"));
        fs::create_dir_all(part.join("Trip/day 1")).unwrap();
        fs::create_dir_all(part.join("empty")).unwrap();
        fs::create_dir_all(&to).unwrap();
        let mut files: Vec<PathBuf> = (0..10_000).map(|i| part.join(format!("{i}.heic"))).collect();
        files.push(part.join("Trip/day 1/a"));
        files.iter().for_each(|f| fs::write(f, "").unwrap());
        fs::write(to.join("7.heic"), "of before").unwrap();
        let began = Instant::now();
        let now = settle(&part, &files, &to).unwrap();
        assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
        assert_eq!(now.len(), 10_002);
        assert_eq!((&now[6], &now[7]), (&to.join("6.heic"), &to.join("7-1.heic")));
        assert_eq!(now[10_000..], [to.join("Trip/day 1/a"), to.join("empty")]);
        assert!(now.iter().all(|f| f.exists()) && !part.exists());
    }

    #[test]
    fn long_names_that_begin_alike() {
        let dir = TempDir::new();
        let mut x = unpack(dir.path());
        let long = "ф".repeat(121);
        for n in ["1", "2"] {
            x.feed(&member(&format!("{long} {n}"), 0o040755, b"")).unwrap();
            x.feed(&file(&format!("{long} {n}/a.txt"), n.as_bytes())).unwrap();
        }
        x.feed(&file(&format!("{long} 1/b.txt"), b"1")).unwrap();
        assert!(x.feed(&member(TRAILER, 0, b"")).unwrap());
        let files = x.finish().unwrap();
        assert_eq!(files.iter().map(|f| fs::read_to_string(f).unwrap()).collect::<Vec<_>>(), ["1", "2", "1"]);
        assert!(files.iter().all(|f| ["a.txt", "b.txt"].contains(&f.file_name().unwrap().to_str().unwrap())));
        assert_ne!(files[0].parent(), files[1].parent());
        assert_eq!(files[0].parent(), files[2].parent());
    }

    #[test]
    fn small_files_do_not_fill_the_disk() {
        let dir = TempDir::new();
        let mut x = unpack(dir.path());
        x.cpio.disk_space = |_| Ok((10 << 20, 100 << 20));
        let small = vec![7; 1 << 19];
        for i in 0..20 {
            x.feed(&file(&i.to_string(), &small)).unwrap();
        }
        x.cpio.disk_space = |_| Ok((5 << 20, 100 << 20)); // what is to stay free
        let more = (20..40).map(|i| x.feed(&file(&i.to_string(), &small))).find(Result::is_err);
        full(more.expect("an error"));
        // Empty ones take room, too
        let mut x = unpack(&dir.path().join("empty"));
        x.cpio.disk_space = |_| Ok((5 << 20, 100 << 20));
        full((0..5000).map(|i| x.feed(&file(&i.to_string(), b""))).find(Result::is_err).expect("an error"));
    }

    #[test]
    fn another_fills_the_disk_during_a_big_file() {
        let dir = TempDir::new();
        let mut x = unpack(dir.path());
        x.cpio.disk_space = |_| Ok((1 << 40, 1 << 40));
        let whole = file("video", &vec![7; 40 << 20]);
        x.feed(&whole[..10 << 20]).unwrap();
        x.cpio.disk_space = |_| Ok((0, 1 << 40));
        full(x.feed(&whole[10 << 20..]));
    }

    #[test]
    fn no_more_than_fits_where_it_goes() {
        let dir = TempDir::new();
        let mut x = unpack(dir.path());
        x.set_room(10);
        x.feed(&file("a", b"123456")).unwrap();
        x.feed(&file("b", b"1234")).unwrap();
        x.feed(&file("c", b"")).unwrap();
        full(x.feed(&file("d", b"1")));
    }

    #[test]
    fn a_little_always_has_room() {
        let mb = |n: u64| n << 20;
        for (free, times, want) in [(mb(500), 1, mb(450)), (mb(500), 2, mb(225)), (mb(30), 1, mb(1)), (mb(30), 2, mb(1)), (mb(1), 2, mb(1) / 2), (0, 1, 0)] {
            assert_eq!(room_on((free, mb(1000)), times), want, "{free} {times}");
        }
    }
}
