// SPDX-License-Identifier: GPL-2.0-only AND MIT
//! OPACK, the compact form of a property list that these messages use, and the TLV8 of the handshake.
//!
//! After omclip and pyatv's support/opack.py, Copyright (c) 2026 Dash Shi, Copyright (c) Pierre Ståhl (MIT License).

use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};

use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(u64),
    Float(f64),
    Str(String),
    Data(Vec<u8>),
    Uuid([u8; 16]),
    List(Vec<Value>),
    Dict(Vec<(Value, Value)>),
}

/// Deeper than any message is
const MAX_DEPTH: usize = 32;
/// A value can point at an earlier one, so a short message could stand for a huge one: with everything copied,
/// no more than this many values and bytes of text and data
const MAX_VALUES: usize = 100_000;
const MAX_BYTES: usize = 64 << 20;
/// The number of entries in the marker; this one stands for "until the end mark"
const ENDLESS: usize = 0xf;
const END: u8 = 0x03;

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::Str(s.into())
    }
}

impl From<u64> for Value {
    fn from(n: u64) -> Self {
        Value::Int(n)
    }
}

impl From<&[u8]> for Value {
    fn from(d: &[u8]) -> Self {
        Value::Data(d.into())
    }
}

/// A dictionary with these names, in this order
pub fn dict<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Dict(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        let Value::Dict(entries) = self else { return None };
        entries.iter().find(|(k, _)| matches!(k, Value::Str(k) if k == key)).map(|(_, v)| v)
    }

    pub fn str(&self) -> Option<&str> {
        if let Value::Str(s) = self { Some(s) } else { None }
    }

    pub fn data(&self) -> Option<&[u8]> {
        if let Value::Data(d) = self { Some(d) } else { None }
    }

    pub fn int(&self) -> Option<u64> {
        if let Value::Int(n) = self { Some(*n) } else { None }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.put(&mut out);
        out
    }

    fn put(&self, out: &mut Vec<u8>) {
        /// The marker for a length: short ones are in it, for longer ones it says how many bytes follow
        fn length(out: &mut Vec<u8>, short: u8, long: u8, n: usize, third: usize) {
            let bytes = (n as u64).to_le_bytes();
            match n {
                0..=0x20 => out.push(short + n as u8),
                0x21..=0xff => out.extend([long, n as u8]),
                0x100..=0xffff => {
                    out.push(long + 1);
                    out.extend(&bytes[..2]);
                }
                _ => {
                    out.push(long + 2);
                    out.extend(&bytes[..third]);
                }
            }
        }
        match self {
            Value::Null => out.push(0x04),
            Value::Bool(yes) => out.push(if *yes { 0x01 } else { 0x02 }),
            Value::Int(n @ 0..0x28) => out.push(*n as u8 + 8),
            Value::Int(n) => {
                let size = match n {
                    0..=0xff => 0,
                    0x100..=0xffff => 1,
                    0x1_0000..=0xffff_ffff => 2,
                    _ => 3,
                };
                out.push(0x30 + size);
                out.extend(&n.to_le_bytes()[..1 << size]);
            }
            Value::Float(f) => {
                out.push(0x36);
                out.extend(f.to_le_bytes());
            }
            Value::Str(s) if s.len() > 0xff_ffff => {
                out.push(0x64);
                out.extend((s.len() as u32).to_le_bytes());
                out.extend(s.as_bytes());
            }
            Value::Str(s) => {
                length(out, 0x40, 0x61, s.len(), 3);
                out.extend(s.as_bytes());
            }
            Value::Data(d) => {
                length(out, 0x70, 0x91, d.len(), 4);
                out.extend(d);
            }
            Value::Uuid(id) => {
                out.push(0x05);
                out.extend(id);
            }
            Value::List(items) => {
                out.push(0xd0 + items.len().min(ENDLESS) as u8);
                items.iter().for_each(|v| v.put(out));
                out.extend((items.len() >= ENDLESS).then_some(END));
            }
            Value::Dict(entries) => {
                out.push(0xe0 + entries.len().min(ENDLESS) as u8);
                for (k, v) in entries {
                    k.put(out);
                    v.put(out);
                }
                out.extend((entries.len() >= ENDLESS).then_some(END));
            }
        }
    }

    /// The value at the start of `data`. What follows it is not looked at.
    pub fn decode(data: &[u8]) -> Result<Value> {
        Decoder { rest: data, seen: Vec::new(), known: HashSet::new(), values: MAX_VALUES, bytes: MAX_BYTES }.value(0)
    }
}

/// Equal for equal values, and quick to look up
type Print = [u8; 32];

struct Decoder<'a> {
    rest: &'a [u8],
    /// Every value that took more than one byte, once: later ones may just point at it. Lists and dictionaries
    /// are not among them.
    seen: Vec<Value>,
    known: HashSet<Print>,
    /// How much there may still be
    values: usize,
    bytes: usize,
}

impl<'a> Decoder<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (part, rest) = self.rest.split_at_checked(n).ok_or_else(|| Error::bad("a message that is cut off"))?;
        self.rest = rest;
        Ok(part)
    }

    fn number(&mut self, bytes: usize) -> Result<u64> {
        let mut raw = [0; 8];
        raw[..bytes].copy_from_slice(self.take(bytes)?);
        Ok(u64::from_le_bytes(raw))
    }

    fn sized(&mut self, bytes: usize) -> Result<&'a [u8]> {
        let n = self.number(bytes)?;
        self.take(usize::try_from(n).unwrap_or(usize::MAX))
    }

    fn at_end(&mut self) -> Result<bool> {
        let end = *self.rest.first().ok_or_else(|| Error::bad("a list without an end"))? == END;
        if end {
            self.rest = &self.rest[1..];
        }
        Ok(end)
    }

    fn pay(&mut self, values: usize, bytes: usize) -> Result<()> {
        let left = self.values.checked_sub(values).zip(self.bytes.checked_sub(bytes));
        (self.values, self.bytes) = left.ok_or_else(|| Error::bad("a message with too much in it"))?;
        Ok(())
    }

    fn print(&mut self, v: &Value) -> Result<Print> {
        let raw = v.encode();
        self.pay(0, raw.len())?;
        Ok(Sha256::digest(raw).into())
    }

    fn value(&mut self, depth: usize) -> Result<Value> {
        if depth > MAX_DEPTH {
            return Err(Error::bad("a message with too many levels"));
        }
        self.pay(1, 0)?;
        let before = self.rest.len();
        let mark = self.take(1)?[0];
        let low = (mark & 0xf) as usize;
        let text = |raw: &[u8]| Value::Str(String::from_utf8_lossy(raw).into_owned());
        let value = match mark {
            0x01 => Value::Bool(true),
            0x02 => Value::Bool(false),
            0x04 => Value::Null,
            0x05 => Value::Uuid(self.take(16)?.try_into().unwrap_or_default()),
            0x06 => Value::Int(self.number(8)?), // a date
            0x07 => Value::Int(u64::MAX), // -1
            0x08..=0x2f => Value::Int(mark as u64 - 8),
            0x30..=0x33 => Value::Int(self.number(1 << low)?),
            0x35 => Value::Float(f32::from_bits(self.number(4)? as u32) as f64),
            0x36 => Value::Float(f64::from_bits(self.number(8)?)),
            0x40..=0x60 => text(self.take(mark as usize - 0x40)?),
            0x61..=0x64 => text(self.sized(low)?),
            0x70..=0x90 => Value::Data(self.take(mark as usize - 0x70)?.into()),
            0x91..=0x94 => Value::Data(self.sized(1 << (low - 1))?.into()),
            0xa0..=0xc0 => return self.earlier(mark as u64 - 0xa0),
            0xc1..=0xc4 => {
                let index = self.number(low)?;
                return self.earlier(index);
            }
            0xd0..=0xdf => {
                let mut items = Vec::new();
                while if low == ENDLESS { !self.at_end()? } else { items.len() < low } {
                    items.push(self.value(depth + 1)?);
                }
                Value::List(items)
            }
            0xe0..=0xef => {
                let (mut entries, mut places) = (Vec::<(Value, Value)>::new(), HashMap::new());
                let mut read = 0;
                while if low == ENDLESS { !self.at_end()? } else { read < low } {
                    let (key, value) = (self.value(depth + 1)?, self.value(depth + 1)?);
                    match *places.entry(self.print(&key)?).or_insert(entries.len()) {
                        at if at < entries.len() => entries[at].1 = value, // the last one counts
                        _ => entries.push((key, value)),
                    }
                    read += 1;
                }
                Value::Dict(entries)
            }
            _ => return Err(Error::bad(format!("a message with an unknown type 0x{mark:02x}"))),
        };
        if before - self.rest.len() > 1 && !matches!(value, Value::List(_) | Value::Dict(_)) {
            let print = self.print(&value)?;
            if self.known.insert(print) {
                self.seen.push(value.clone());
            }
        }
        Ok(value)
    }

    /// A pointer to nothing is no reason to throw away the rest of the message
    fn earlier(&mut self, index: u64) -> Result<Value> {
        let found = usize::try_from(index).ok().and_then(|i| self.seen.get(i)).cloned();
        let Some(v) = found else { return Ok(Value::Str(format!("<objref {index}>"))) };
        self.pay(0, v.str().map_or(0, str::len) + v.data().map_or(0, <[u8]>::len))?;
        Ok(v)
    }
}

// -------------------------------------------------------------------------------------------------- TLV8

/// Type, length, value; a value of more than 255 bytes takes several
pub fn tlv8(items: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, value) in items {
        let mut rest = *value;
        loop {
            let (piece, more) = rest.split_at(rest.len().min(255));
            out.extend([*tag, piece.len() as u8]);
            out.extend(piece);
            rest = more;
            if rest.is_empty() {
                break;
            }
        }
    }
    out
}

/// The value with this tag, put together from its pieces
pub fn tlv8_get(mut data: &[u8], wanted: u8) -> Option<Vec<u8>> {
    let mut out = None;
    while let [tag, len, rest @ ..] = data {
        let (piece, more) = rest.split_at(rest.len().min(*len as usize));
        if *tag == wanted {
            out.get_or_insert_with(Vec::new).extend(piece);
        }
        data = more;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// A short message must stay cheap, whatever it says it stands for
    #[track_caller]
    fn is_quick(data: &[u8]) -> Result<Value> {
        let start = Instant::now();
        let out = Value::decode(data);
        assert!(start.elapsed().as_secs() < 20, "{:?} for {} bytes", start.elapsed(), data.len());
        out
    }

    #[test]
    fn a_short_message_cannot_become_a_huge_one() {
        // One long text, many times
        let mut raw = vec![0xdf, 0x92];
        raw.extend(60_000u16.to_le_bytes());
        raw.extend(vec![7; 60_000]);
        raw.extend(vec![0xa0; 50_000]);
        raw.push(END);
        assert!(is_quick(&raw).is_err());
        // Every list with the one before it many times: nothing can point at a list
        let mut raw = vec![0xdf, 0x43, b'a', b'b', b'c'];
        for n in 0..30 {
            raw.extend([0xdd].into_iter().chain([0xa0 + n; 13]));
        }
        raw.push(END);
        assert!(is_quick(&raw).unwrap().encode().len() < 10_000);
        let deep = |levels: usize| [vec![0xd1; levels], vec![0x01]].concat();
        assert!(Value::decode(&deep(MAX_DEPTH)).is_ok() && is_quick(&deep(1 << 20)).is_err());
        // Names that have the ones before them in them
        let name = [vec![0xe1; MAX_DEPTH - 1], [&[0x93][..], &(8u32 << 20).to_le_bytes(), &vec![7; 8 << 20]].concat(), vec![0x01; MAX_DEPTH - 1]].concat();
        assert!(is_quick(&name).is_err());
    }

    /// Lists and dictionaries have no place among the values that can be pointed at
    #[test]
    fn what_a_pointer_counts() {
        let nested = dict([("a", dict([("b", "test".into())])), ("c", Value::List(vec!["more".into()])), ("d", "more".into())]);
        // Counted: 0 a, 1 b, 2 test, 3 c, 4 more, 5 d
        assert_eq!(Value::decode(b"\xe3Aa\xe1AbDtestAc\xd1DmoreAd\xa4").unwrap(), nested);
        let flat = dict([("a", Value::Bool(false)), ("b", "test".into()), ("c", "test".into())]);
        assert_eq!(Value::decode(b"\xe3Aa\x02AbDtestAc\xa2").unwrap(), flat);
    }

    #[test]
    fn minus_one() {
        let message = dict([("n", u64::MAX.into()), ("_x", 5.into())]);
        assert_eq!(Value::decode(b"\xe2An\x07B_x\x0d").unwrap(), message);
    }

    #[test]
    fn many_different_values() {
        let texts = |n: u32| (0..n).flat_map(|n| format!("E{n:05}").into_bytes()); // 0x45, a text of five
        let list: Vec<u8> = [0xdf].into_iter().chain(texts(90_000)).chain([END]).collect();
        assert!(matches!(is_quick(&list), Ok(Value::List(l)) if l.len() == 90_000));
        let names: Vec<u8> = [0xef].into_iter().chain(texts(90_000)).chain([END]).collect();
        assert!(matches!(is_quick(&names), Ok(Value::Dict(d)) if d.len() == 45_000));
        let ones: Vec<u8> = [0xdf].into_iter().chain(std::iter::repeat_n(0x01, 1 << 24)).chain([END]).collect();
        assert!(is_quick(&ones).is_err());
    }

    #[test]
    fn a_large_picture_fits() {
        let picture = vec![9; 10 << 20];
        let message = dict([("_c", dict([("rActPayload", picture[..].into())])), ("_t", 3.into())]);
        assert_eq!(Value::decode(&message.encode()).unwrap(), message);
    }
}
