// SPDX-License-Identifier: GPL-2.0-only
//! Apple's property lists, the binary form and the XML one, both ways.
//!
//! What we read here comes from strangers. A binary list may name the same object any number of times, so
//! a few hundred bytes can stand for billions of values: every list has a budget, and one that goes over
//! it is refused.

use std::collections::HashMap;

use serde_json::{Map, Value};

use crate::util::{base64, unbase64};
use crate::{Error, Result};

/// Values one list may hold. A request for ten thousand files has 120,000.
const MAX_VALUES: usize = 500_000;
const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq)]
pub enum Plist {
    Null,
    Bool(bool),
    Int(i128),
    Real(f64),
    /// Seconds since 1 January 2001
    Date(f64),
    Data(Vec<u8>),
    Text(String),
    Uid(u64),
    Array(Vec<Plist>),
    Dict(Vec<(String, Plist)>),
}

impl From<&str> for Plist {
    fn from(v: &str) -> Self {
        Plist::Text(v.into())
    }
}

impl From<String> for Plist {
    fn from(v: String) -> Self {
        Plist::Text(v)
    }
}

impl From<bool> for Plist {
    fn from(v: bool) -> Self {
        Plist::Bool(v)
    }
}

impl From<u64> for Plist {
    fn from(v: u64) -> Self {
        Plist::Int(v.into())
    }
}

/// A dictionary of these entries
pub fn dict<const N: usize>(entries: [(&str, Plist); N]) -> Plist {
    Plist::Dict(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn bad(text: &str) -> Error {
    Error::bad(format!("unreadable property list: {text}"))
}

impl Plist {
    /// Either form
    pub fn read(data: &[u8]) -> Result<Plist> {
        if data.starts_with(b"bplist00") {
            Binary::read(data)
        } else {
            let text = std::str::from_utf8(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data)).map_err(|_| bad("neither binary nor text"))?;
            if !text.starts_with("<?xml") && !text.starts_with("<plist") {
                return Err(bad("neither binary nor XML"));
            }
            Xml { rest: text, left: MAX_VALUES }.read()
        }
    }

    /// An entry of a dictionary
    pub fn get(&self, key: &str) -> Option<&Plist> {
        match self {
            // The last one counts if there are two with the same name
            Plist::Dict(d) => d.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<&str> {
        if let Plist::Text(t) = self { Some(t) } else { None }
    }

    pub fn data(&self) -> Option<&[u8]> {
        if let Plist::Data(d) = self { Some(d) } else { None }
    }

    pub fn array(&self) -> &[Plist] {
        if let Plist::Array(a) = self { a } else { &[] }
    }

    /// Without what JSON has no word for: data becomes null.
    pub fn to_json(&self) -> Value {
        match self {
            Plist::Null | Plist::Data(_) => Value::Null,
            Plist::Bool(b) => (*b).into(),
            Plist::Int(n) => i64::try_from(*n).map(Value::from).or_else(|_| u64::try_from(*n).map(Value::from)).unwrap_or(Value::Null),
            Plist::Real(n) | Plist::Date(n) => (*n).into(),
            Plist::Text(t) => t.as_str().into(),
            Plist::Uid(n) => (*n).into(),
            Plist::Array(a) => a.iter().map(Plist::to_json).collect(),
            Plist::Dict(d) => Value::Object(d.iter().map(|(k, v)| (k.clone(), v.to_json())).collect::<Map<_, _>>()),
        }
    }

    /// The binary form, byte for byte what Python's plistlib makes of the same values
    pub fn to_binary(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.flatten(self);
        w.finish()
    }
}

// ------------------------------------------------------------------------------------------------- binary

struct Binary<'a> {
    data: &'a [u8],
    offsets: Vec<usize>,
    ref_size: usize,
    left: usize,
    left_bytes: usize,
}

fn number(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |n, b| n << 8 | u64::from(*b))
}

impl<'a> Binary<'a> {
    fn read(data: &'a [u8]) -> Result<Plist> {
        let end = data.len().checked_sub(32).filter(|e| *e >= 8).ok_or_else(|| bad("too short"))?;
        let trailer = &data[end..];
        let (offset_size, ref_size) = (trailer[6] as usize, trailer[7] as usize);
        if !(1..=8).contains(&offset_size) || !(1..=8).contains(&ref_size) {
            return Err(bad("strange sizes"));
        }
        let field = |at: usize| usize::try_from(number(&trailer[at..at + 8])).map_err(|_| bad("out of range"));
        let (count, top, table) = (field(8)?, field(16)?, field(24)?);
        let table = count.checked_mul(offset_size).and_then(|len| table.checked_add(len).map(|e| table..e))
            .and_then(|r| data[..end].get(r)).ok_or_else(|| bad("the table of offsets is not all there"))?;
        let offsets = table.chunks(offset_size).map(|o| usize::try_from(number(o)).unwrap_or(usize::MAX)).collect();
        let mut b = Binary { data: &data[..end], offsets, ref_size, left: MAX_VALUES, left_bytes: data.len() * 4 + (1 << 20) };
        b.object(top, 0)
    }

    fn slice(&self, at: usize, len: usize) -> Result<&'a [u8]> {
        at.checked_add(len).and_then(|end| self.data.get(at..end)).ok_or_else(|| bad("it ends too early"))
    }

    /// The length of something, and where it starts
    fn length(&self, at: usize, low: usize) -> Result<(usize, usize)> {
        if low != 15 {
            return Ok((low, at));
        }
        let size = 1usize << (self.slice(at, 1)?[0] & 3);
        let len = usize::try_from(number(self.slice(at + 1, size)?)).map_err(|_| bad("out of range"))?;
        Ok((len, at + 1 + size))
    }

    fn bytes(&mut self, at: usize, len: usize) -> Result<&'a [u8]> {
        let s = self.slice(at, len)?;
        self.left_bytes = self.left_bytes.checked_sub(len).ok_or_else(|| bad("too much in it"))?;
        Ok(s)
    }

    fn refs(&self, at: usize, count: usize) -> Result<impl Iterator<Item = usize> + use<'a>> {
        let len = count.checked_mul(self.ref_size).ok_or_else(|| bad("out of range"))?;
        Ok(self.slice(at, len)?.chunks(self.ref_size).map(|r| usize::try_from(number(r)).unwrap_or(usize::MAX)))
    }

    fn object(&mut self, index: usize, depth: usize) -> Result<Plist> {
        self.left = self.left.checked_sub(1).ok_or_else(|| bad("too many values"))?;
        if depth > MAX_DEPTH {
            return Err(bad("nested too deeply"));
        }
        let at = *self.offsets.get(index).ok_or_else(|| bad("a reference to nothing"))?;
        let token = self.slice(at, 1)?[0];
        let (at, low) = (at + 1, (token & 15) as usize);
        Ok(match token >> 4 {
            0 => match low {
                0 => Plist::Null,
                8 => Plist::Bool(false),
                9 => Plist::Bool(true),
                15 => Plist::Data(Vec::new()),
                _ => return Err(bad("unknown value")),
            },
            1 if low < 3 => Plist::Int(number(self.slice(at, 1 << low)?).into()),
            1 if low == 3 => Plist::Int((number(self.slice(at, 8)?) as i64).into()),
            1 if low == 4 => Plist::Int(i128::from_be_bytes(self.slice(at, 16)?.try_into().unwrap())),
            2 if low == 2 => Plist::Real(f32::from_be_bytes(self.slice(at, 4)?.try_into().unwrap()).into()),
            2 if low == 3 => Plist::Real(f64::from_be_bytes(self.slice(at, 8)?.try_into().unwrap())),
            3 if low == 3 => Plist::Date(f64::from_be_bytes(self.slice(at, 8)?.try_into().unwrap())),
            4 => {
                let (len, at) = self.length(at, low)?;
                Plist::Data(self.bytes(at, len)?.to_vec())
            }
            5 => {
                let (len, at) = self.length(at, low)?;
                let raw = self.bytes(at, len)?;
                Plist::Text(std::str::from_utf8(raw).ok().filter(|t| t.is_ascii()).ok_or_else(|| bad("text that is none"))?.into())
            }
            6 => {
                let (len, at) = self.length(at, low)?;
                let raw = self.bytes(at, len.checked_mul(2).ok_or_else(|| bad("out of range"))?)?;
                let units = raw.chunks(2).map(|u| u16::from_be_bytes([u[0], u[1]]));
                Plist::Text(char::decode_utf16(units).collect::<Result<_, _>>().map_err(|_| bad("text that is none"))?)
            }
            8 if low < 8 => Plist::Uid(number(self.slice(at, low + 1)?)),
            10 => {
                let (len, at) = self.length(at, low)?;
                let refs = self.refs(at, len)?;
                Plist::Array(refs.map(|r| self.object(r, depth + 1)).collect::<Result<_>>()?)
            }
            13 => {
                let (len, at) = self.length(at, low)?;
                let keys = self.refs(at, len)?;
                let values = self.refs(at + len * self.ref_size, len)?;
                let entry = |(k, v)| match self.object(k, depth + 1)? {
                    Plist::Text(key) => Ok((key, self.object(v, depth + 1)?)),
                    _ => Err(bad("a name that is not text")),
                };
                Plist::Dict(keys.zip(values).map(entry).collect::<Result<_>>()?)
            }
            _ => return Err(bad("unknown value")),
        })
    }
}

#[derive(PartialEq, Eq, Hash)]
enum Key<'a> {
    Bool(bool),
    Int(i128),
    Real(u64),
    Date(u64),
    Data(&'a [u8]),
    Text(&'a str),
}

enum Item<'a> {
    Null,
    Uid(u64),
    One(Key<'a>),
    /// Array: what is in it. Dictionary: the names, then the values.
    Many(u8, usize, Vec<usize>),
}

#[derive(Default)]
struct Writer<'a> {
    items: Vec<Item<'a>>,
    known: HashMap<Key<'a>, usize>,
}

impl<'a> Writer<'a> {
    fn one(&mut self, key: Key<'a>, again: Key<'a>) -> usize {
        let next = self.items.len();
        let at = *self.known.entry(key).or_insert(next);
        if at == next {
            self.items.push(Item::One(again));
        }
        at
    }

    fn text(&mut self, t: &'a str) -> usize {
        self.one(Key::Text(t), Key::Text(t))
    }

    fn flatten(&mut self, v: &'a Plist) -> usize {
        let at = self.items.len();
        match v {
            Plist::Null => self.items.push(Item::Null),
            Plist::Uid(n) => self.items.push(Item::Uid(*n)),
            Plist::Bool(b) => return self.one(Key::Bool(*b), Key::Bool(*b)),
            Plist::Int(n) => return self.one(Key::Int(*n), Key::Int(*n)),
            Plist::Real(n) => return self.one(Key::Real(n.to_bits()), Key::Real(n.to_bits())),
            Plist::Date(n) => return self.one(Key::Date(n.to_bits()), Key::Date(n.to_bits())),
            Plist::Data(d) => return self.one(Key::Data(d), Key::Data(d)),
            Plist::Text(t) => return self.text(t),
            Plist::Array(a) => {
                self.items.push(Item::Null);
                let refs = a.iter().map(|v| self.flatten(v)).collect();
                self.items[at] = Item::Many(0xa0, a.len(), refs);
            }
            Plist::Dict(d) => {
                self.items.push(Item::Null);
                let mut sorted: Vec<_> = d.iter().collect();
                sorted.sort_by(|a, b| a.0.cmp(&b.0));
                let mut refs: Vec<usize> = sorted.iter().map(|(k, _)| self.text(k)).collect();
                refs.extend(sorted.iter().map(|(_, v)| self.flatten(v)).collect::<Vec<_>>());
                self.items[at] = Item::Many(0xd0, d.len(), refs);
            }
        }
        at
    }

    fn finish(self) -> Vec<u8> {
        let mut out = b"bplist00".to_vec();
        let ref_size = width(self.items.len());
        let mut offsets = Vec::with_capacity(self.items.len());
        for item in &self.items {
            offsets.push(out.len());
            match item {
                Item::Null => out.push(0),
                Item::Uid(n) => {
                    let size = width(*n as usize);
                    out.push(0x80 | (size as u8 - 1));
                    put(&mut out, *n, size);
                }
                Item::One(Key::Bool(b)) => out.push(8 | u8::from(*b)),
                Item::One(Key::Int(n)) => match u64::try_from(*n) {
                    Ok(n) if n < 1 << 63 => {
                        let size = width(n as usize);
                        out.push(0x10 | size.trailing_zeros() as u8);
                        put(&mut out, n, size);
                    }
                    _ if i64::try_from(*n).is_ok() => {
                        out.push(0x13);
                        put(&mut out, *n as i64 as u64, 8);
                    }
                    _ => {
                        out.push(0x14);
                        out.extend(n.to_be_bytes());
                    }
                },
                Item::One(Key::Real(n)) => {
                    out.push(0x23);
                    put(&mut out, *n, 8);
                }
                Item::One(Key::Date(n)) => {
                    out.push(0x33);
                    put(&mut out, *n, 8);
                }
                Item::One(Key::Data(d)) => {
                    start(&mut out, 0x40, d.len());
                    out.extend(*d);
                }
                Item::One(Key::Text(t)) if t.is_ascii() => {
                    start(&mut out, 0x50, t.len());
                    out.extend(t.bytes());
                }
                Item::One(Key::Text(t)) => {
                    start(&mut out, 0x60, t.encode_utf16().count());
                    out.extend(t.encode_utf16().flat_map(u16::to_be_bytes));
                }
                Item::Many(token, len, refs) => {
                    start(&mut out, *token, *len);
                    refs.iter().for_each(|r| put(&mut out, *r as u64, ref_size));
                }
            }
        }
        let table = out.len();
        let offset_size = width(table);
        offsets.iter().for_each(|o| put(&mut out, *o as u64, offset_size));
        out.extend([0, 0, 0, 0, 0, 0, offset_size as u8, ref_size as u8]);
        [self.items.len(), 0, table].iter().for_each(|n| put(&mut out, *n as u64, 8));
        out
    }
}

/// Bytes a number takes: 1, 2, 4 or 8
fn width(n: usize) -> usize {
    match n as u64 {
        0..0x100 => 1,
        0x100..0x1_0000 => 2,
        0x1_0000..0x1_0000_0000 => 4,
        _ => 8,
    }
}

fn put(out: &mut Vec<u8>, n: u64, size: usize) {
    out.extend(&n.to_be_bytes()[8 - size..]);
}

fn start(out: &mut Vec<u8>, token: u8, len: usize) {
    if len < 15 {
        out.push(token | len as u8);
    } else {
        let size = width(len);
        out.extend([token | 15, 0x10 | size.trailing_zeros() as u8]);
        put(out, len as u64, size);
    }
}

// ---------------------------------------------------------------------------------------------------- XML

struct Xml<'a> {
    rest: &'a str,
    left: usize,
}

enum Tag<'a> {
    Open(&'a str),
    Empty(&'a str),
    Close(&'a str),
}

impl<'a> Xml<'a> {
    fn read(mut self) -> Result<Plist> {
        let Some(Tag::Open("plist")) = self.tag()? else { return Err(bad("no <plist>")) };
        let tag = self.tag()?.ok_or_else(|| bad("nothing in it"))?;
        self.value(tag, 0)
    }

    /// Up to and with `end`; what stood before it
    fn until(&mut self, end: &str) -> Result<&'a str> {
        let (before, after) = self.rest.split_once(end).ok_or_else(|| bad("it ends too early"))?;
        self.rest = after;
        Ok(before)
    }

    /// The next tag, past white space, comments and declarations
    fn tag(&mut self) -> Result<Option<Tag<'a>>> {
        loop {
            self.rest = self.rest.trim_start();
            if self.rest.is_empty() {
                return Ok(None);
            } else if self.rest.starts_with("<!--") {
                self.until("-->")?;
            } else if self.rest.starts_with("<?") || self.rest.starts_with("<!") {
                if self.until(">")?.contains('[') {
                    return Err(bad("it declares things of its own"));
                }
            } else {
                self.rest = self.rest.strip_prefix('<').ok_or_else(|| bad("text between the values"))?;
                let inside = self.until(">")?;
                let name = |s: &'a str| s.split_whitespace().next().unwrap_or_default();
                return Ok(Some(if let Some(s) = inside.strip_prefix('/') {
                    Tag::Close(name(s))
                } else if let Some(s) = inside.strip_suffix('/') {
                    Tag::Empty(name(s))
                } else {
                    Tag::Open(name(inside))
                }));
            }
        }
    }

    /// The text up to the closing tag
    fn inside(&mut self, name: &str) -> Result<String> {
        let raw = self.until("<")?;
        if self.until(">")?.strip_prefix('/').map(str::trim_end) != Some(name) {
            return Err(bad("a tag inside text"));
        }
        unescape(raw).ok_or_else(|| bad("an unknown entity"))
    }

    fn value(&mut self, tag: Tag<'a>, depth: usize) -> Result<Plist> {
        self.left = self.left.checked_sub(1).ok_or_else(|| bad("too many values"))?;
        if depth > MAX_DEPTH {
            return Err(bad("nested too deeply"));
        }
        let name = match tag {
            Tag::Empty(name) => {
                return Ok(match name {
                    "true" => Plist::Bool(true),
                    "false" => Plist::Bool(false),
                    "string" => Plist::Text(String::new()),
                    "data" => Plist::Data(Vec::new()),
                    "array" => Plist::Array(Vec::new()),
                    "dict" => Plist::Dict(Vec::new()),
                    _ => return Err(bad("an unknown tag")),
                });
            }
            Tag::Close(_) => return Err(bad("a value is missing")),
            Tag::Open(name) => name,
        };
        Ok(match name {
            "array" => {
                let mut out = Vec::new();
                loop {
                    match self.tag()?.ok_or_else(|| bad("it ends too early"))? {
                        Tag::Close("array") => return Ok(Plist::Array(out)),
                        tag => out.push(self.value(tag, depth + 1)?),
                    }
                }
            }
            "dict" => {
                let mut out = Vec::new();
                loop {
                    let key = match self.tag()?.ok_or_else(|| bad("it ends too early"))? {
                        Tag::Close("dict") => return Ok(Plist::Dict(out)),
                        Tag::Open("key") => self.inside("key")?,
                        Tag::Empty("key") => String::new(),
                        _ => return Err(bad("a name is missing")),
                    };
                    let tag = self.tag()?.ok_or_else(|| bad("it ends too early"))?;
                    out.push((key, self.value(tag, depth + 1)?));
                }
            }
            "string" | "date" => Plist::Text(self.inside(name)?),
            "data" => Plist::Data(unbase64(&self.inside(name)?).ok_or_else(|| bad("data that is none"))?),
            "integer" => Plist::Int(self.inside(name)?.trim().parse().map_err(|_| bad("a number that is none"))?),
            "real" => Plist::Real(self.inside(name)?.trim().parse().map_err(|_| bad("a number that is none"))?),
            "true" | "false" => {
                self.inside(name)?;
                Plist::Bool(name == "true")
            }
            _ => return Err(bad("an unknown tag")),
        })
    }
}

fn unescape(raw: &str) -> Option<String> {
    let mut parts = raw.split('&');
    let mut out = parts.next()?.to_string();
    for part in parts {
        let (entity, text) = part.split_once(';')?;
        out.push(match entity {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let n = entity.strip_prefix('#')?;
                char::from_u32(match n.strip_prefix('x') {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => n.parse().ok()?,
                })?
            }
        });
        out.push_str(text);
    }
    Some(out)
}

impl Plist {
    /// As XML, with the keys in order. An error for what has no form there, or none that we need.
    pub fn to_xml(&self) -> Result<Vec<u8>> {
        let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
                                    \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n");
        self.xml(&mut out, 0)?;
        out += "</plist>\n";
        Ok(out.into_bytes())
    }

    fn xml(&self, out: &mut String, depth: usize) -> Result<()> {
        let tabs = "\t".repeat(depth);
        let line = match self {
            Plist::Bool(yes) => format!("<{yes}/>"),
            Plist::Int(n) => format!("<integer>{n}</integer>"),
            Plist::Real(n) => format!("<real>{n:?}</real>"),
            Plist::Text(t) => format!("<string>{}</string>", escape(t)?),
            Plist::Data(d) => {
                let mut lines = String::from("<data>\n");
                // As wide as others make them: 76 with the indent, but not less than 16
                for piece in d.chunks(76usize.saturating_sub(8 * depth).max(16) / 4 * 3) {
                    lines += &format!("{tabs}{}\n", base64(piece));
                }
                lines + &tabs + "</data>"
            }
            Plist::Array(items) if items.is_empty() => "<array/>".into(),
            Plist::Dict(entries) if entries.is_empty() => "<dict/>".into(),
            Plist::Array(items) => {
                *out += &format!("{tabs}<array>\n");
                items.iter().try_for_each(|item| item.xml(out, depth + 1))?;
                "</array>".into()
            }
            Plist::Dict(entries) => {
                *out += &format!("{tabs}<dict>\n");
                let mut entries: Vec<_> = entries.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (key, value) in entries {
                    *out += &format!("{tabs}\t<key>{}</key>\n", escape(key)?);
                    value.xml(out, depth + 1)?;
                }
                "</dict>".into()
            }
            Plist::Null | Plist::Date(_) | Plist::Uid(_) => return Err(bad("a value we do not write")),
        };
        *out += &format!("{tabs}{line}\n");
        Ok(())
    }
}

fn escape(text: &str) -> Result<String> {
    if text.chars().any(|c| c < ' ' && !"\t\n\r".contains(c)) {
        return Err(Error::bad("a text with control characters cannot be written"));
    }
    Ok(text.replace("\r\n", "\n").replace('\r', "\n").replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;"))
}

/// A bookmark file (.webloc) for an address
pub fn webloc(url: &str) -> Result<Vec<u8>> {
    dict([("URL", url.into())]).to_xml()
}

/// The address in a bookmark file
pub fn webloc_url(data: &[u8]) -> Option<String> {
    Plist::read(data).ok()?.get("URL")?.text().map(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_and_back() {
        let all = dict([
            ("Text", "ascii".into()), ("Wide", "Фото 😀".into()), ("Yes", true.into()), ("Again", "ascii".into()),
            ("Long", "x".repeat(300).into()), ("Data", Plist::Data(vec![1; 70_000])), ("Real", Plist::Real(-1.5)),
            ("Numbers", Plist::Array([0, 255, 256, 65_535, 65_536, 1 << 32, (1 << 63) - 1, 1 << 63, -1].map(Plist::Int).to_vec())),
            ("Files", Plist::Array(vec![dict([("FileName", "a".into())]), dict([])])),
        ]);
        let Plist::Dict(mut want) = all.clone() else { unreachable!() };
        want.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(Plist::read(&all.to_binary()).unwrap(), Plist::Dict(want.clone()));
        assert_eq!(Plist::read(&all.to_xml().unwrap()).unwrap(), Plist::Dict(want));
    }

    /// Lists of the same list, thirty deep: two to the thirtieth values in 300 bytes
    #[test]
    fn a_small_list_cannot_become_a_huge_one() {
        let mut data = b"bplist00".to_vec();
        let mut offsets = Vec::new();
        for i in 0..30u8 {
            offsets.push(data.len() as u8);
            data.extend([0xa2, i + 1, i + 1]);
        }
        offsets.push(data.len() as u8);
        data.push(9);
        let table = data.len() as u64;
        data.extend(&offsets);
        data.extend([0, 0, 0, 0, 0, 0, 1, 1]);
        [offsets.len() as u64, 0, table].iter().for_each(|n| data.extend(n.to_be_bytes()));
        assert!(Plist::read(&data).unwrap_err().to_string().contains("too many values"));
        // One that holds itself
        data[9] = 0;
        assert!(Plist::read(&data).is_err());
    }

    #[test]
    fn as_xml() {
        let all = dict([("b", Plist::Real(0.0)), ("a", Plist::Array(vec![Plist::Data(vec![0; 50]), "<&>\r".into(), true.into()])), ("c", dict([]))]);
        let (_, body) = std::str::from_utf8(&all.to_xml().unwrap()).unwrap().split_once("<plist version=\"1.0\">\n").map(|(a, b)| (a.len(), b.to_string())).unwrap();
        assert_eq!(body, format!("<dict>\n\t<key>a</key>\n\t<array>\n\t\t<data>\n\t\t{}\n\t\t{}\n\t\t</data>\n\t\t<string>&lt;&amp;&gt;\n</string>\n\t\t<true/>\n\
                                  \t</array>\n\t<key>b</key>\n\t<real>0.0</real>\n\t<key>c</key>\n\t<dict/>\n</dict>\n</plist>\n", "A".repeat(60), "AAAAAAA="));
        assert!(Plist::Null.to_xml().is_err());
    }

    #[test]
    fn bookmarks() {
        let url = "https://example.org/?a=1&b=<2>";
        assert_eq!(webloc_url(&webloc(url).unwrap()).unwrap(), url);
        assert_eq!(webloc_url(&dict([("URL", url.into())]).to_binary()).unwrap(), url);
        assert_eq!(webloc_url(b"<?xml version='1.0'?><plist><dict><!-- x --><key>Other</key><array><true/></array><key>URL</key>\
                                <string>a&#38;b&#x3b;</string></dict></plist>").unwrap(), "a&b;");
        for wrong in [&b""[..], b"text", b"<?xml?><plist><dict><key>URL</key></dict></plist>", b"<plist><dict><key>URL",
                      b"<!DOCTYPE x [<!ENTITY a \"b\">]><plist><string>&a;</string></plist>", b"bplist00"] {
            assert_eq!(webloc_url(wrong), None);
        }
        assert!(webloc("a\u{1}b").is_err());
    }
}
