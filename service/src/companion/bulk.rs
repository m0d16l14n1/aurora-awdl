// SPDX-License-Identifier: GPL-2.0-only AND MIT
//! What is too long to come along with the answer about the clipboard. A device then only leaves a note: the
//! name of a service it has opened for this copy. There it gives the contents over a second connection, and
//! copied files one by one, each as an archive with that file in it.
//!
//! It wants to see the certificate of the account on that connection.

use std::fs::{self, File};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ring::digest;
use rustls::ClientConfig;

use super::pasteboard::{Archive, Pasteboard};
use super::session::Fault;
use crate::archive::{fit_name, free_name};
use crate::plist::{Plist, dict};
use crate::sock::Stop;
use crate::tls::{Got, Tls};
use crate::util::hex;
use crate::{Error, Result};

pub const SERVICE: &str = "_continuity._tcp.local.";

const CONNECT_TIME: Duration = Duration::from_secs(10);
/// For all of it
const WHOLE_TIME: Duration = Duration::from_secs(180);
/// It says something every few seconds, also when it has to look for the contents first
const SILENCE: Duration = Duration::from_secs(30);

// The kinds of messages
const ABOUT: u32 = 3;
const ABOUT_ANSWER: u32 = 4;
const CONTENTS: u32 = 5;
const CONTENTS_ANSWER: u32 = 6;
const FILE: u32 = 7;
const FILE_ANSWER: u32 = 8;

/// Contents come in pieces of some 100 KB
const MAX_MESSAGE: usize = 16 << 20;
const MAX_REPLY: usize = 64 << 10;
/// What describes the file in an archive has to be within this
const MAX_HEAD: usize = 256 << 10;

/// Where the contents are
#[derive(Debug, PartialEq)]
pub struct Note {
    /// Of the service
    pub name: String,
    /// The device wants to have this back as it gave it
    author: Vec<u8>,
}

impl Note {
    pub fn read(board: &Pasteboard) -> Result<Note> {
        let note = Plist::read(&board.contents)?;
        let name = note.get("bonjour_name").and_then(Plist::text).filter(|n| !n.is_empty());
        let author = match note.get("author_data") {
            Some(Plist::Data(d)) => d.clone(),
            Some(d @ Plist::Dict(_)) => d.to_binary(),
            _ => Vec::new(),
        };
        Ok(Note { name: name.ok_or_else(|| Error::bad("a note that does not say where the contents are"))?.into(), author })
    }
}

/// What came: the contents in their place, and the files
#[derive(Debug)]
pub struct Fetched {
    pub board: Pasteboard,
    pub files: Vec<PathBuf>,
    /// Files that did not come
    pub missing: usize,
}

pub struct Fetch<'a> {
    /// With the certificate of the account
    pub tls: Arc<ClientConfig>,
    /// The files go here
    pub folder: &'a Path,
    /// For the contents, and for each file
    pub most: u64,
    /// Whether there is room for so much
    pub room: &'a dyn Fn(u64) -> bool,
    pub stop: &'a Arc<Stop>,
}

impl Fetch<'_> {
    /// Fetch what this note is about. `Refused` if it can never work with this copy.
    pub fn run(&self, about: &Pasteboard, note: &Note, to: SocketAddr) -> Result<Fetched, Fault> {
        self.exchange(about, note, to).map_err(|e| if self.stop.is_set() { Fault::Stopped } else { e })
    }

    fn exchange(&self, about: &Pasteboard, note: &Note, to: SocketAddr) -> Result<Fetched, Fault> {
        let mut tls = Tls::connect(to, self.tls.clone(), self.stop.clone(), CONNECT_TIME)?;
        let ask = first_question(&note.author);
        tls.write(&[&[1], &(ask.len() as u32).to_be_bytes(), &ask])?;
        let mut stream = Stream::new(tls, WHOLE_TIME);
        let head = stream.take(5)?;
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        if head[0] != 1 || len > MAX_REPLY {
            return Err(Error::bad("an answer in a form we do not know").into());
        }
        if !agrees(&stream.take(len)?)? {
            return Err(Error::bad("the other device does not give the contents").into());
        }

        stream.send(ABOUT, b"\0")?;
        let mut board = Pasteboard::read(piece(&stream.wait(ABOUT_ANSWER)?)?.0)?;
        let size = if board.size > 0 { board.size } else { about.size };
        if size as u64 > self.most {
            return Err(Fault::Refused(format!("{size} bytes are too many")));
        }
        stream.send(CONTENTS, b"\0")?;
        let mut contents = Vec::new();
        loop {
            let message = stream.wait(CONTENTS_ANSWER)?;
            let (data, last) = piece(&message)?;
            contents.extend_from_slice(data);
            if contents.len() > size || last && contents.len() < size {
                return Err(Error::bad(format!("{} bytes instead of {size}", contents.len())).into());
            }
            if last {
                break;
            }
        }
        (board.contents, board.size, board.elsewhere) = (contents, size, false);

        let wanted: Vec<String> = board.items.iter().flatten().filter(|k| k.uti == "public.file-url").filter_map(|k| uuid(&k.uuid)).collect();
        let mut files = Vec::new();
        for uuid in &wanted {
            match self.file(&mut stream, uuid) {
                Ok(path) => files.push(path),
                Err(e) if self.stop.is_set() => return Err(e.into()),
                Err(e) => {
                    log::info!("A copied file did not come: {e}");
                    break; // the rest of it may still be on its way: nothing after it can be told apart
                }
            }
        }
        Ok(Fetched { board, missing: wanted.len() - files.len(), files })
    }

    fn file(&self, stream: &mut Stream, uuid: &str) -> Result<PathBuf> {
        // {"supportsCompression": false, "uuid": uuid}
        stream.send(FILE, &[&b"\x82\xb3supportsCompression\xc2\xa4uuid\xd9"[..], &[uuid.len() as u8], uuid.as_bytes()].concat())?;
        let mut unpack = Unpack { fetch: self, head: Vec::new(), landing: None };
        loop {
            let message = stream.wait(FILE_ANSWER)?;
            let (data, last) = piece(&message)?;
            unpack.feed(data)?;
            if last {
                return unpack.finish();
            }
        }
    }
}

/// As a device writes one itself; it compares the text
fn uuid(raw: &[u8]) -> Option<String> {
    let text = hex(raw.get(..16)?).to_uppercase();
    Some([&text[..8], &text[8..12], &text[12..16], &text[16..20], &text[20..]].join("-"))
}

/// The question that opens the stream, as an archive of objects that point at each other
fn first_question(author: &[u8]) -> Vec<u8> {
    let class = |names: &[&str]| dict([("$classname", names[0].into()), ("$classes", Plist::Array(names.iter().map(|n| (*n).into()).collect()))]);
    let at = |places: &[u64]| Plist::Array(places.iter().map(|n| Plist::Uid(*n)).collect());
    let number = |n: u64| dict([("$class", Plist::Uid(5)), ("NS.number", n.into())]);
    let objects = vec![
        "$null".into(),
        class(&["NSDictionary", "NSObject"]),
        "StreamMessageType".into(),
        "StreamMessageVersion".into(),
        "RequestAuthorData".into(),
        class(&["NSNumber", "NSValue", "NSObject"]),
        number(0),
        number(1),
        class(&["NSData", "NSObject"]),
        dict([("$class", Plist::Uid(8)), ("NS.data", Plist::Data(author.into()))]),
        dict([("$class", Plist::Uid(1)), ("NS.keys", at(&[2, 3, 4])), ("NS.objects", at(&[6, 7, 9]))]),
    ];
    dict([("$archiver", "NSKeyedArchiver".into()), ("$version", 100_000.into()), ("$objects", Plist::Array(objects)),
          ("$top", dict([("root", Plist::Uid(10))]))]).to_binary()
}

fn agrees(answer: &[u8]) -> Result<bool> {
    let archive = Plist::read(answer)?;
    let (objects, root) = Archive::open(&archive)?;
    let said = objects.entries(root).into_iter().find(|(key, _)| *key == "CompanionStreamConnectResponse").map(|(_, v)| v);
    // A number may be an object of its own
    let said = said.map(|v| ["NS.number", "NS.intval", "NS.boolval"].iter().find_map(|key| v.get(key)).unwrap_or(v));
    Ok(!matches!(said, None | Some(Plist::Null | Plist::Bool(false) | Plist::Int(0))))
}

// ------------------------------------------------------------------------------------------------ messages

struct Stream {
    tls: Tls,
    /// What was read, and how much of it is used
    held: Vec<u8>,
    used: usize,
    until: Instant,
}

impl Stream {
    fn new(tls: Tls, within: Duration) -> Stream {
        Stream { tls, held: Vec::new(), used: 0, until: Instant::now() + within }
    }

    fn take(&mut self, n: usize) -> Result<Vec<u8>> {
        while self.held.len() - self.used < n {
            self.held.drain(..self.used);
            self.used = 0;
            let left = self.until.saturating_duration_since(Instant::now());
            match self.tls.read(&mut self.held, Some(left.min(SILENCE))) {
                Got::Data if !left.is_zero() => {}
                Got::End => return Err(Error::bad("the other device broke off")),
                _ => return Err(Error::bad("the other device takes too long")),
            }
        }
        let part = &self.held[self.used..][..n];
        self.used += n;
        Ok(part.into())
    }

    fn send(&mut self, kind: u32, value: &[u8]) -> Result<()> {
        let len = (MARK.len() + value.len()) as u32;
        Ok(self.tls.write(&[b"C\x01", &kind.to_be_bytes(), &len.to_be_bytes(), MARK, value])?)
    }

    /// The next message of this kind. Others in between say that it is still there, or how much there is.
    fn wait(&mut self, kind: u32) -> Result<Vec<u8>> {
        loop {
            let head = self.take(10)?;
            if !head.starts_with(b"C\x01") {
                return Err(Error::bad("the other device speaks another form of this"));
            }
            let number = |at: usize| u32::from_be_bytes(head[at..at + 4].try_into().expect("four bytes"));
            let len = number(6) as usize;
            if len > MAX_MESSAGE {
                return Err(Error::bad("a message that is too long"));
            }
            let body = self.take(len)?;
            if number(2) == kind {
                return Ok(body);
            }
        }
    }
}

/// Before the value in each message, which is written as MessagePack
const MARK: &[u8] = b"MP\x03\x05";

/// What a message brings, and whether it is the last one
fn piece(body: &[u8]) -> Result<(&[u8], bool)> {
    let read = || {
        let mut pack = Pack(body.strip_prefix(MARK)?);
        let kind = pack.number(1)? as u8;
        let entries = match kind {
            0x80..=0x8f => u64::from(kind & 0xf),
            0xde => pack.number(2)?,
            0xdf => pack.number(4)?,
            _ => return None,
        };
        let (mut data, mut at, mut of) = (None, None, None);
        for _ in 0..entries {
            let (key, value) = (pack.next(8)?, pack.next(8)?);
            match (key, value) {
                (Item::Bytes(b"data"), Item::Bytes(d)) => data = Some(d),
                (Item::Bytes(b"packetNum"), Item::Number(n)) => at = Some(n),
                (Item::Bytes(b"totalNum"), Item::Number(n)) => of = Some(n),
                _ => {}
            }
        }
        Some((data?, at == of))
    };
    read().ok_or_else(|| Error::bad("a message without contents"))
}

struct Pack<'a>(&'a [u8]);

enum Item<'a> {
    Number(u64),
    /// Text, too
    Bytes(&'a [u8]),
    Other,
}

impl<'a> Pack<'a> {
    fn take(&mut self, n: u64) -> Option<&'a [u8]> {
        let (piece, rest) = self.0.split_at_checked(n.try_into().ok()?)?;
        self.0 = rest;
        Some(piece)
    }

    fn number(&mut self, bytes: u64) -> Option<u64> {
        Some(self.take(bytes)?.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
    }

    fn next(&mut self, depth: u32) -> Option<Item<'a>> {
        let kind = self.number(1)? as u8;
        let (low, wide) = (u64::from(kind), |first: u8| 1 << (kind - first));
        let inside = match kind {
            0..=0x7f => return Some(Item::Number(low)),
            0xcc..=0xcf => return self.number(wide(0xcc)).map(Item::Number),
            0xd0..=0xd3 => return self.number(wide(0xd0)).map(Item::Number),
            0xa0..=0xbf => return self.take(low & 0x1f).map(Item::Bytes),
            0xc4..=0xc6 => return self.number(wide(0xc4)).and_then(|n| self.take(n)).map(Item::Bytes),
            0xd9..=0xdb => return self.number(wide(0xd9)).and_then(|n| self.take(n)).map(Item::Bytes),
            0xca => return self.take(4).map(|_| Item::Other),
            0xcb => return self.take(8).map(|_| Item::Other),
            0xc0 | 0xc2 | 0xc3 | 0xe0.. => 0,
            0x80..=0x8f => 2 * (low & 0xf),
            0x90..=0x9f => low & 0xf,
            0xdc | 0xdd => self.number(2 * wide(0xdc))?,
            0xde | 0xdf => 2 * self.number(2 * wide(0xde))?,
            _ => return None,
        };
        for _ in 0..inside {
            self.next(depth.checked_sub(1)?)?;
        }
        Some(Item::Other)
    }
}

// ----------------------------------------------------------------------------------------------- a file

/// Takes the one file out of an archive while that comes in.
///
/// An archive has a record for each thing in it: "AA01", the length of the record, then fields. Behind a
/// record is what its fields only give the size of: the file itself, and its attributes.
struct Unpack<'a> {
    fetch: &'a Fetch<'a>,
    /// All of it, until the record of the file is there
    head: Vec<u8>,
    landing: Option<Landing>,
}

struct Landing {
    path: PathBuf,
    file: File,
    /// Bytes of the file that are still to come
    left: u64,
    /// Bytes behind the file that belong to it
    behind: u64,
    /// The start of what comes after that
    next: Vec<u8>,
    sum: Option<(digest::Context, Vec<u8>)>,
    done: bool,
}

impl Drop for Landing {
    fn drop(&mut self) {
        if !self.done {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Unpack<'_> {
    fn feed(&mut self, data: &[u8]) -> Result<()> {
        if let Some(landing) = &mut self.landing {
            return landing.write(data);
        }
        self.head.extend_from_slice(data);
        let Some((at, entry)) = Record::of_file(&self.head)? else {
            return if self.head.len() > MAX_HEAD { Err(Error::bad("an archive without a file")) } else { Ok(()) };
        };
        let head = std::mem::take(&mut self.head);
        self.landing.insert(self.fetch.land(entry)?).write(&head[at..])
    }

    fn finish(mut self) -> Result<PathBuf> {
        let mut landing = self.landing.take().ok_or_else(|| Error::bad("an archive without a file"))?;
        if landing.left > 0 {
            return Err(Error::bad("the file is not complete"));
        }
        if landing.next == MAGIC {
            return Err(Error::bad("a folder, or several files in one"));
        }
        if landing.sum.take().is_some_and(|(sum, right)| sum.finish().as_ref() != right) {
            return Err(Error::bad("the file is damaged"));
        }
        landing.done = true;
        Ok(landing.path.clone())
    }
}

impl Fetch<'_> {
    fn land(&self, entry: Record) -> Result<Landing> {
        let (before, size) = entry.data.unwrap_or_default();
        if entry.size.is_some_and(|whole| whole != size) {
            return Err(Error::bad("a file that is packed in a way we do not know"));
        }
        let name = entry.path.rsplit('/').next().unwrap_or_default();
        let name: String = name.chars().filter(|c| !c.is_control()).collect();
        if matches!(name.trim(), "" | "." | "..") {
            return Err(Error::bad("a file without a name"));
        }
        if size > self.most || !(self.room)(size) {
            return Err(Error::bad(format!("there is no room for a file of {size} bytes")));
        }
        let path = free_name(self.folder, &fit_name(&name))?;
        let file = File::create_new(&path)?;
        let sum = entry.sum.map(|(how, right)| (digest::Context::new(how), right));
        Ok(Landing { path, file, left: size, behind: entry.pool - before - size, next: Vec::new(), sum, done: false })
    }
}

impl Landing {
    fn write(&mut self, data: &[u8]) -> Result<()> {
        let cut = |data: &[u8], left: u64| data.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let (ours, rest) = data.split_at(cut(data, self.left));
        self.file.write_all(ours)?;
        if let Some((sum, _)) = &mut self.sum {
            sum.update(ours);
        }
        self.left -= ours.len() as u64;
        let (skipped, rest) = rest.split_at(cut(rest, self.behind));
        self.behind -= skipped.len() as u64;
        self.next.extend(rest.iter().take(MAGIC.len() - self.next.len()));
        Ok(())
    }
}

const MAGIC: &[u8] = b"AA01";

/// What is needed of a record
#[derive(Default)]
struct Record {
    kind: u8,
    path: String,
    size: Option<u64>,
    /// How much is behind the record before the file itself, and how long that is
    data: Option<(u64, u64)>,
    /// All that is behind the record
    pool: u64,
    sum: Option<(&'static digest::Algorithm, Vec<u8>)>,
}

impl Record {
    /// The record of the file, and where the file begins. None if more is needed for that.
    fn of_file(head: &[u8]) -> Result<Option<(usize, Record)>> {
        let mut at = 0;
        loop {
            let Some(start) = head.get(at..).filter(|h| h.len() >= 6) else { return Ok(None) };
            let len = usize::from(u16::from_le_bytes([start[4], start[5]]));
            if !start.starts_with(MAGIC) || len < 6 {
                return Err(Error::bad("not an archive"));
            }
            let Some(fields) = start.get(6..len) else { return Ok(None) };
            let record = Record::read(fields).ok_or_else(|| Error::bad("an archive in a form we do not know"))?;
            let skip = match record.kind {
                b'F' => record.data.unwrap_or_default().0,
                b'D' if record.path.is_empty() => record.pool, // the folder it is in
                _ => return Err(Error::bad("a folder, or something else that is not a file")),
            };
            at = usize::try_from(skip).ok().and_then(|n| n.checked_add(at + len)).ok_or_else(|| Error::bad("not an archive"))?;
            if record.kind == b'F' {
                return Ok((at <= head.len()).then_some((at, record)));
            }
        }
    }

    /// A field: three letters, one for the form of its value, the value
    fn read(mut fields: &[u8]) -> Option<Record> {
        let mut out = Record::default();
        while !fields.is_empty() {
            let (head, rest) = fields.split_at_checked(4)?;
            let (key, form) = head.split_at(3);
            let (len, rest) = match form[0] {
                b'*' => (0, rest),
                b'1' => (1, rest),
                b'2' | b'A' => (2, rest),
                b'4' | b'B' | b'F' => (4, rest),
                b'8' | b'C' | b'S' => (8, rest),
                b'T' => (12, rest),
                b'G' => (20, rest),
                b'H' => (32, rest),
                b'I' => (48, rest),
                b'J' => (64, rest),
                b'P' => {
                    let (len, rest) = rest.split_at_checked(2)?;
                    (u16::from_le_bytes([len[0], len[1]]).into(), rest)
                }
                _ => return None,
            };
            let (value, rest) = rest.split_at_checked(len)?;
            fields = rest;
            let number = || value.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b)); // for up to 8 bytes
            match (key, form[0]) {
                (b"TYP", b'1') => out.kind = value[0],
                (b"PAT", b'P') => out.path = String::from_utf8_lossy(value).into(),
                (b"SIZ", b'1' | b'2' | b'4' | b'8') => out.size = Some(number()),
                (b"SH1", b'G') => out.sum = out.sum.or(Some((&digest::SHA1_FOR_LEGACY_USE_ONLY, value.into()))),
                (b"SH2", b'H') => out.sum = Some((&digest::SHA256, value.into())),
                (_, b'A' | b'B' | b'C') => {
                    if key == b"DAT" {
                        out.data = Some((out.pool, number()));
                    }
                    out.pool = out.pool.checked_add(number())?;
                }
                _ => {}
            }
        }
        Some(out)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::cert::Cert;
    use crate::clip::pair;
    use crate::companion::pasteboard::Kind;
    use crate::tls;
    use crate::util::{TempDir, sha256, sha256_hex, unhex};
    use std::net::TcpListener;
    use std::thread::{self, JoinHandle};

    const POOL: &[u8] = b"\x54\0\0\0com.apple.quarantine\x000081;6acc469c;";
    const UUID: [u8; 16] = [0x77, 0x5d, 0xf1, 0x8b, 0xe2, 0x62, 0x48, 0xc2, 0x8a, 0xa6, 0xd1, 0x69, 0x78, 0x13, 0x1d, 0xf6];

    fn record(fields: &[&[u8]]) -> Vec<u8> {
        let fields = fields.concat();
        [MAGIC, &(6 + fields.len() as u16).to_le_bytes(), &fields].concat()
    }

    fn folder(path: &str) -> Vec<u8> {
        let pool = (POOL.len() as u16).to_le_bytes();
        let fields = record(&[b"TYP1D", b"MOD2\xed\x01", b"MTMT", &[7; 12], b"PATP", &(path.len() as u16).to_le_bytes(), path.as_bytes(), b"XATA", &pool, b"ACLA", &pool]);
        [&fields, POOL, POOL].concat()
    }

    fn file(path: &str, data: &[u8], sum: [u8; 32]) -> Vec<u8> {
        let size = (data.len() as u32).to_le_bytes();
        let fields = record(&[b"TYP1F", b"CTMS", &[7; 8], b"SIZ4", &size, b"PATP", &(path.len() as u16).to_le_bytes(), path.as_bytes(),
                              b"DATB", &size, b"XATA", &(POOL.len() as u16).to_le_bytes(), b"CKSF\x01\x02\x03\x04", b"SH1G", &[9; 20], b"SH2H", &sum]);
        [&fields, data, POOL].concat()
    }

    /// The archive a device makes of a file
    pub(crate) fn archive(name: &str, data: &[u8]) -> Vec<u8> {
        [folder(""), file(name, data, sha256(data))].concat()
    }

    /// `step` bytes at a time
    fn unpack(archive: &[u8], step: usize, folder: &Path, most: u64) -> Result<PathBuf> {
        let fetch = Fetch { tls: tls::client_config()?, folder, most, room: &|_| true, stop: &Arc::default() };
        let mut unpack = Unpack { fetch: &fetch, head: Vec::new(), landing: None };
        archive.chunks(step).try_for_each(|piece| unpack.feed(piece))?;
        unpack.finish()
    }

    #[test]
    fn a_file_out_of_its_archive() {
        let dir = TempDir::new();
        let data: Vec<u8> = (0..10_000u32).map(|n| (n % 251) as u8).collect();
        let whole = archive("Фото 1.heic", &data);
        for step in [1, 7, 4096, 1 << 20] {
            let path = unpack(&whole, step, dir.path(), 1 << 20).unwrap();
            assert_eq!(fs::read(&path).unwrap(), data);
            assert_eq!(path.file_name().unwrap(), "Фото 1.heic");
            fs::remove_file(path).unwrap();
        }
        // A file that is there stays, and one without anything in it is a file, too
        fs::write(dir.path().join("a.txt"), "mine").unwrap();
        let path = unpack(&archive("a.txt", b""), 50, dir.path(), 1 << 20).unwrap();
        assert_eq!((path.file_name().unwrap().to_str(), fs::read(&path).unwrap()), (Some("a-1.txt"), vec![]));
        assert_eq!(fs::read(dir.path().join("a.txt")).unwrap(), b"mine");
        // It lands in the folder, whatever it is called
        let path = unpack(&archive("../../x/b\n.txt", b"b"), 50, dir.path(), 1 << 20).unwrap();
        assert_eq!(path, dir.path().join("b.txt"));
    }

    #[test]
    fn nothing_is_left_of_a_bad_one() {
        let dir = TempDir::new();
        let good = archive("a.txt", b"some text");
        let bad = |archive: &[u8], most| {
            let why = unpack(archive, 64, dir.path(), most).unwrap_err().to_string();
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0, "{why}");
            why
        };
        assert_eq!(bad(&good, 8), "there is no room for a file of 9 bytes");
        assert_eq!(bad(&good[..good.len() - POOL.len() - 1], 100), "the file is not complete");
        assert_eq!(bad(&file("a.txt", b"some text", sha256(b"other text")), 100), "the file is damaged");
        assert_eq!(bad(&[&good[..], &file("b.txt", b"b", sha256(b"b"))].concat(), 100), "a folder, or several files in one");
        assert_eq!(bad(&[folder(""), folder("holidays"), good.clone()].concat(), 100), "a folder, or something else that is not a file");
        assert_eq!(bad(&archive("..", b"x"), 100), "a file without a name");
        assert_eq!(bad(&folder(""), 100), "an archive without a file");
        assert_eq!(bad(b"nothing like it", 100), "not an archive");
        assert_eq!(bad(b"AA01\x0b\0QQQ?x", 100), "an archive in a form we do not know");
        assert_eq!(bad(&record(&[b"TYP1F", b"PATP\x01\0a", b"SIZ1\x09", b"DATA\x05\0"]), 100), "a file that is packed in a way we do not know");
        // Sizes that do not fit into anything
        assert_eq!(bad(&record(&[b"TYP1D", b"PATP\0\0", b"XATC", &[0xff; 8]]), 100), "not an archive");
        assert_eq!(bad(&record(&[b"TYP1D", b"PATP\0\0", b"XATC", &[0xff; 8], b"ACLC", &[0xff; 8]]), 100), "an archive in a form we do not know");
    }

    /// One that a Mac sent, cut short
    #[test]
    fn a_real_archive() {
        let whole = include_bytes!("../../../tests/companion/fixtures/applearchive-1727.slice.aar");
        let dir = TempDir::new();
        let path = unpack(whole, 1000, dir.path(), 1 << 20).unwrap();
        assert_eq!(fs::read(path).unwrap(), whole[457..457 + 4096]);
    }

    /// The note a Mac left, and the question it took
    #[test]
    fn a_real_question() {
        let contents = unhex("62706c6973743030d30102030405065b617574686f725f646174615c626f6e6a6f75725f6e616d655f100f6d6573736167655f76657273696f6e4f10\
            ca62706c6973743030d301020304050659756e697175655f69645a6d616e616765725f696459636c69656e745f69645f102430454635324536322d43\
            3638322d344537382d393846432d3146463938333437313237425f102434353632414434352d394533342d344437372d394139322d46343436323030\
            32323541315f102442353335383834382d374333422d343231302d384246392d353031324341333044383243080f19242e557c000000000000010100\
            00000000000007000000000000000000000000000000a35c39376231663733343664313910010008000f001b0028003a010701140000000000000201\
            000000000000000700000000000000000000000000000116").unwrap();
        let note = Note::read(&Pasteboard { contents, ..Pasteboard::default() }).unwrap();
        assert_eq!(note.name, "97b1f7346d19");
        let question = first_question(&note.author);
        // It had 690 bytes there: an equal reference was in it only once. The objects are the same
        assert_eq!((question.len(), sha256_hex(&question).as_str()), (694, "5fc92d53c00e8fcb645d55a3d7895b904efa56fad3362e335423e42408660077"));
    }

    #[test]
    fn packed_values() {
        let body = |rest: &[u8]| [MARK, rest].concat();
        assert_eq!(piece(&body(b"\x83\xa4data\xc4\x02hi\xa9packetNum\x02\xa8totalNum\xce\0\0\0\x02")).unwrap(), (&b"hi"[..], true));
        assert_eq!(piece(&body(b"\x83\xa9packetNum\x01\xa8totalNum\x02\xa4data\xc5\0\x02hi")).unwrap(), (&b"hi"[..], false));
        assert_eq!(piece(&body(b"\x82\xa1x\x92\x81\xa1y\xcb12345678\xc0\xa4data\xc4\0")).unwrap(), (&b""[..], true));
        for bad in [&b"\0"[..], b"\x81\xa4data\xc4\x05hi", b"\x81\xa4text\xa1x", b"\xdf\xff\xff\xff\xff", b"\x81\xa1x\xdd\xff\xff\xff\xff", b""] {
            assert!(piece(&body(bad)).is_err());
        }
        assert!(piece(&body(&[&[0x81, 0xa1, b'x'][..], &[0x91; 5000]].concat())).is_err());
        assert!(piece(b"\x81\xa4data\xc4\0").is_err());
    }

    fn packed(data: &[u8], at: u8, of: u8) -> Vec<u8> {
        [b"\x83\xa4data\xc6", &(data.len() as u32).to_be_bytes()[..], data, b"\xa9packetNum", &[at], b"\xa8totalNum", &[of]].concat()
    }

    /// An archive of the clipboard as a device writes it
    pub(crate) fn board_archive(items: &[Vec<Kind>], contents: &[u8], size: usize) -> Vec<u8> {
        let items = items.iter().map(|kinds| {
            let kinds = kinds.iter().map(|k| (k.uti.clone(), dict([
                ("UASharedPasteboardTypeInfoOffsetKey", (k.offset as u64).into()), ("UASharedPasteboardTypeInfoSizeKey", (k.size as u64).into()),
                ("UASharedPasteboardTypeInfoUUIDKey", dict([("NS.uuidbytes", Plist::Data(k.uuid.clone()))])),
            ])));
            dict([("UASharedPasteboardItemInfoTypesKey", Plist::Dict(kinds.collect()))])
        });
        let info = dict([("UASharedPasteboardInfoItemsKey", Plist::Array(items.collect())), ("UASharedPasteboardInfoDataSizeKey", (size as u64).into())]);
        let root = dict([("UASharedPasteboardInfoWrapperPBInfoKey", info), ("UASharedPasteboardInfoWrapperExtraDataKey", Plist::Data(contents.into()))]);
        dict([("$objects", Plist::Array(vec!["$null".into(), root])), ("$top", dict([("root", Plist::Uid(1))]))]).to_binary()
    }

    pub(crate) fn note_for(name: &str) -> Vec<u8> {
        dict([("bonjour_name", name.into()), ("author_data", Plist::Data(b"author".to_vec())), ("message_version", 1.into())]).to_binary()
    }

    /// A device that holds something large
    #[derive(Clone, Default)]
    pub(crate) struct Holder {
        pub items: Vec<Vec<Kind>>,
        pub contents: Vec<u8>,
        /// The size it says
        pub size: usize,
        /// The archives of the files, in this order
        pub files: Vec<Vec<u8>>,
        pub no: bool,
    }

    impl Holder {
        /// For one caller, who must show `cert`
        pub(crate) fn serve(self, l: TcpListener, cert: Vec<u8>) -> JoinHandle<Result<()>> {
            thread::spawn(move || {
                let folder = TempDir::new();
                let me = pair::Identity::load(folder.path())?;
                let tls = Tls::accept(l.accept()?.0, me.server_config()?, Arc::default(), CONNECT_TIME)?;
                assert_eq!(tls.peer_certificate().map(|c| c.to_vec()), Some(cert));
                let mut s = Stream::new(tls, Duration::from_secs(20));
                let head = s.take(5)?;
                assert_eq!(s.take(u32::from_be_bytes(head[1..].try_into().unwrap()) as usize)?, first_question(b"author"));
                let answer = dict([("CompanionStreamConnectResponse", u64::from(!self.no).into())]);
                let answer = dict([("$objects", Plist::Array(vec!["$null".into(), answer])), ("$top", dict([("root", Plist::Uid(1))]))]).to_binary();
                s.tls.write(&[&[1], &(answer.len() as u32).to_be_bytes(), &answer])?;
                s.send(9, b"\x81\xa9totalSize\x05")?;
                s.wait(ABOUT)?;
                s.send(10, b"\0")?;
                s.send(ABOUT_ANSWER, &[b"\x81\xa4data\xc6", &(board_archive(&self.items, b"", self.size).len() as u32).to_be_bytes()[..],
                                       &board_archive(&self.items, b"", self.size)].concat())?;
                s.wait(CONTENTS)?;
                let (first, second) = self.contents.split_at(self.contents.len() / 2);
                s.send(CONTENTS_ANSWER, &packed(first, 1, 2))?;
                s.send(CONTENTS_ANSWER, &packed(second, 2, 2))?;
                for file in &self.files {
                    let asked = s.wait(FILE)?;
                    assert!(asked.ends_with(b"\xa4uuid\xd9\x24775DF18B-E262-48C2-8AA6-D16978131DF6"), "{asked:?}");
                    let pieces: Vec<_> = file.chunks(file.len().div_ceil(3)).collect();
                    for (n, data) in pieces.iter().enumerate() {
                        s.send(10, b"\0")?;
                        s.send(FILE_ANSWER, &packed(data, n as u8 + 1, pieces.len() as u8))?;
                    }
                }
                let _ = s.take(1); // until the other side has read it all
                Ok(())
            })
        }
    }

    pub(crate) fn a_file(offset: usize, size: usize) -> Vec<Kind> {
        vec![Kind { uti: "public.file-url".into(), offset, size, uuid: UUID.into(), ..Kind::default() }]
    }

    fn fetch(holder: Holder, folder: &Path) -> Result<Fetched, Fault> {
        let cert = Cert::make("me").unwrap();
        let about = Pasteboard { items: holder.items.clone(), contents: note_for("x"), size: 300, elsewhere: true };
        let l = TcpListener::bind("[::1]:0").unwrap();
        let to = l.local_addr().unwrap();
        let serving = holder.serve(l, cert.chain[0].to_vec());
        let fetch = Fetch { tls: tls::client_config_showing(&cert).unwrap(), folder, most: 1000, room: &|_| true, stop: &Arc::default() };
        let got = fetch.run(&about, &Note::read(&about).unwrap(), to);
        let _ = serving.join().unwrap();
        got
    }

    #[test]
    fn contents_and_files() {
        let dir = TempDir::new();
        let contents = vec![b'c'; 300];
        let holder = Holder { items: vec![a_file(0, 20), a_file(20, 20)], contents: contents.clone(), size: 300,
                              files: vec![archive("a.txt", b"one"), archive("a.txt", b"two")], no: false };
        let got = fetch(holder.clone(), dir.path()).unwrap();
        assert_eq!((got.board.contents.as_slice(), got.board.elsewhere, got.missing), (&contents[..], false, 0));
        assert_eq!(got.files.iter().map(|f| fs::read_to_string(f).unwrap()).collect::<Vec<_>>(), ["one", "two"]);
        // One that is too large does not take the rest along
        let got = fetch(Holder { files: vec![archive("b.txt", b"one"), archive("c.txt", &[0; 2000])], ..holder.clone() }, dir.path()).unwrap();
        assert_eq!((got.files.len(), got.missing), (1, 1));

        assert!(matches!(fetch(Holder { size: 2000, ..holder.clone() }, dir.path()), Err(Fault::Refused(_))));
        for bad in [Holder { size: 299, ..holder.clone() }, Holder { size: 301, ..holder.clone() }, Holder { no: true, ..holder }] {
            assert!(matches!(fetch(bad, dir.path()), Err(Fault::Other(_))));
        }
    }

    #[test]
    fn many_small_messages() {
        let l = TcpListener::bind("[::1]:0").unwrap();
        let to = l.local_addr().unwrap();
        let t: JoinHandle<Result<()>> = thread::spawn(move || {
            let mut far = Stream::new(Tls::connect(to, tls::client_config().unwrap(), Arc::default(), CONNECT_TIME)?, WHOLE_TIME);
            far.tls.write(&[&b"C\x01\0\0\0\x0a\0\0\0\0".repeat(3_000_000)])?;
            far.send(ABOUT, b"\0")?;
            let _ = far.take(1); // until the other side has read it all
            Ok(())
        });
        let config = tls::server_config(&Cert::make("me").unwrap()).unwrap();
        let mut s = Stream::new(Tls::accept(l.accept().unwrap().0, config, Arc::default(), CONNECT_TIME).unwrap(), WHOLE_TIME);
        let start = Instant::now();
        assert_eq!(s.wait(ABOUT).unwrap(), [MARK, b"\0"].concat());
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
        drop(s);
        t.join().unwrap().unwrap();
    }

    #[test]
    fn stopped_while_it_waits() {
        let l = TcpListener::bind("[::1]:0").unwrap();
        let (to, stop) = (l.local_addr().unwrap(), Arc::new(Stop::default()));
        let ended = stop.clone();
        let t = thread::spawn(move || {
            let sock = l.accept().unwrap();
            ended.now();
            drop(sock);
        });
        let about = Pasteboard { contents: note_for("x"), size: 300, elsewhere: true, ..Pasteboard::default() };
        let fetch = Fetch { tls: tls::client_config().unwrap(), folder: Path::new("/nonexistent"), most: 1000, room: &|_| true, stop: &stop };
        assert!(matches!(fetch.run(&about, &Note::read(&about).unwrap(), to), Err(Fault::Stopped)));
        t.join().unwrap();
    }
}
