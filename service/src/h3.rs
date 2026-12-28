// SPDX-License-Identifier: GPL-2.0-only
//! HTTP/3 without the network: frames (RFC 9114) and the coding of headers (QPACK, RFC 9204).
//!
//! We offer no dynamic table, so all that can come is the fixed one and plain text, Huffman-coded or not.

use std::sync::OnceLock;

use crate::upload::{Headers, MAX_FIELDS};
use crate::{Error, Result};

pub const DATA: u64 = 0;
pub const HEADERS: u64 = 1;
pub const SETTINGS: u64 = 4;

/// The longest HEADERS frame: fifty times what a real one has (see `MAX_FIELDS`). A stranger may have us keep one
/// for each of its requests.
pub const MAX_HEAD: u64 = 16 << 10;

/// The streams each side opens beside the requests: control (its settings come first on it), and the two of
/// QPACK, which stay empty without a dynamic table.
pub const STREAMS: [&[u8]; 3] = [&[0x00, SETTINGS as u8, 4, 1, 0, 7, 0], &[0x02], &[0x03]];

/// Frames that may not come with a request: CANCEL_PUSH, SETTINGS, GOAWAY, MAX_PUSH_ID, and those of HTTP/2.
/// Anything else that is unknown is to be skipped.
pub fn misplaced(kind: u64) -> bool {
    matches!(kind, 2..=9 | 0xd)
}

/// A number as QUIC writes it, in 1, 2, 4 or 8 bytes
pub fn put_number(out: &mut Vec<u8>, n: u64) {
    match n {
        0..0x40 => out.push(n as u8),
        0x40..0x4000 => out.extend((n as u16 | 0x4000).to_be_bytes()),
        0x4000..0x4000_0000 => out.extend((n as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend((n | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// The number at the start of `data` and what follows it. None: it is not all here yet.
fn number(data: &[u8]) -> Option<(u64, &[u8])> {
    let (raw, rest) = data.split_at_checked(1 << (data.first()? >> 6))?;
    let first = u64::from(raw[0] & 0x3f);
    Some((raw[1..].iter().fold(first, |n, b| n << 8 | u64::from(*b)), rest))
}

/// The head of a frame: its kind, its length, and how many bytes the head takes
pub fn frame(data: &[u8]) -> Option<(u64, u64, usize)> {
    let (kind, rest) = number(data)?;
    let (len, rest) = number(rest)?;
    Some((kind, len, data.len() - rest.len()))
}

pub fn put_frame(out: &mut Vec<u8>, kind: u64, body: &[u8]) {
    put_number(out, kind);
    put_number(out, body.len() as u64);
    out.extend_from_slice(body);
}

/// RFC 9204, appendix A: name=value
const STATIC: &str = "\
    :authority=|:path=/|age=0|content-disposition=|content-length=0|cookie=|date=|etag=|if-modified-since=|\
    if-none-match=|last-modified=|link=|location=|referer=|set-cookie=|:method=CONNECT|:method=DELETE|:method=GET|\
    :method=HEAD|:method=OPTIONS|:method=POST|:method=PUT|:scheme=http|:scheme=https|:status=103|:status=200|\
    :status=304|:status=404|:status=503|accept=*/*|accept=application/dns-message|accept-encoding=gzip, deflate, br|\
    accept-ranges=bytes|access-control-allow-headers=cache-control|access-control-allow-headers=content-type|\
    access-control-allow-origin=*|cache-control=max-age=0|cache-control=max-age=2592000|\
    cache-control=max-age=604800|cache-control=no-cache|cache-control=no-store|\
    cache-control=public, max-age=31536000|content-encoding=br|content-encoding=gzip|\
    content-type=application/dns-message|content-type=application/javascript|content-type=application/json|\
    content-type=application/x-www-form-urlencoded|content-type=image/gif|content-type=image/jpeg|\
    content-type=image/png|content-type=text/css|content-type=text/html; charset=utf-8|content-type=text/plain|\
    content-type=text/plain;charset=utf-8|range=bytes=0-|strict-transport-security=max-age=31536000|\
    strict-transport-security=max-age=31536000; includesubdomains|\
    strict-transport-security=max-age=31536000; includesubdomains; preload|vary=accept-encoding|vary=origin|\
    x-content-type-options=nosniff|x-xss-protection=1; mode=block|:status=100|:status=204|:status=206|:status=302|\
    :status=400|:status=403|:status=421|:status=425|:status=500|accept-language=|\
    access-control-allow-credentials=FALSE|access-control-allow-credentials=TRUE|access-control-allow-headers=*|\
    access-control-allow-methods=get|access-control-allow-methods=get, post, options|\
    access-control-allow-methods=options|access-control-expose-headers=content-length|\
    access-control-request-headers=content-type|access-control-request-method=get|\
    access-control-request-method=post|alt-svc=clear|authorization=|\
    content-security-policy=script-src 'none'; object-src 'none'; base-uri 'none'|early-data=1|expect-ct=|\
    forwarded=|if-range=|origin=|purpose=prefetch|server=|timing-allow-origin=*|upgrade-insecure-requests=1|\
    user-agent=|x-forwarded-for=|x-frame-options=deny|x-frame-options=sameorigin";

fn fixed() -> &'static [(&'static str, &'static str)] {
    static TABLE: OnceLock<Vec<(&str, &str)>> = OnceLock::new();
    TABLE.get_or_init(|| STATIC.split('|').filter_map(|f| f.split_once('=')).collect())
}

/// A number that begins in the low `bits` of a byte with `flags` above them
fn put_int(out: &mut Vec<u8>, flags: u8, bits: u32, n: usize) {
    let most = (1usize << bits) - 1;
    if n < most {
        return out.push(flags | n as u8);
    }
    out.push(flags | most as u8);
    let mut n = n - most;
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// These headers, for a HEADERS frame. The names are in lower case.
pub fn encode(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = vec![0, 0]; // nothing from a dynamic table
    for (name, value) in fields {
        debug_assert!(!name.contains(|c: char| c.is_ascii_uppercase()));
        if let Some(i) = fixed().iter().position(|f| f == &(*name, *value)) {
            put_int(&mut out, 0xc0, 6, i);
            continue;
        }
        if let Some(i) = fixed().iter().position(|f| f.0 == *name) {
            put_int(&mut out, 0x50, 4, i);
        } else {
            put_int(&mut out, 0x20, 3, name.len());
            out.extend_from_slice(name.as_bytes());
        }
        put_int(&mut out, 0, 7, value.len());
        out.extend_from_slice(value.as_bytes());
    }
    out
}

fn bad(text: &str) -> Error {
    Error::bad(format!("unreadable HTTP/3 headers: {text}"))
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn byte(&mut self) -> Result<u8> {
        let (first, rest) = self.0.split_first().ok_or_else(|| bad("too short"))?;
        self.0 = rest;
        Ok(*first)
    }

    fn int(&mut self, first: u8, bits: u32) -> Result<usize> {
        let most = (1u64 << bits) - 1;
        let mut n = u64::from(first) & most;
        if n == most {
            for shift in (0..).step_by(7) {
                let b = self.byte()?;
                if shift > 28 {
                    return Err(bad("a number too large"));
                }
                n += u64::from(b & 0x7f) << shift;
                if b < 0x80 {
                    break;
                }
            }
        }
        usize::try_from(n).map_err(|_| bad("a number too large"))
    }

    /// Text whose length begins in the low `bits` of `first`, the bit above says if it is Huffman-coded
    fn text(&mut self, first: u8, bits: u32) -> Result<String> {
        let len = self.int(first, bits)?;
        let (raw, rest) = self.0.split_at_checked(len).ok_or_else(|| bad("too short"))?;
        self.0 = rest;
        let raw = if first >> bits & 1 == 1 { huffman(raw)? } else { raw.to_vec() };
        String::from_utf8(raw).or_else(|e| Ok(e.into_bytes().into_iter().map(char::from).collect())) // Latin-1, then
    }

    fn fixed(&mut self, first: u8, bits: u32) -> Result<(&'static str, &'static str)> {
        let i = self.int(first, bits)?;
        fixed().get(i).copied().ok_or_else(|| bad("not in the table"))
    }
}

/// What a HEADERS frame says
pub fn decode(data: &[u8]) -> Result<Headers> {
    let mut f = Fields(data);
    let first = f.byte()?;
    if f.int(first, 8)? != 0 {
        return Err(bad("they need a dynamic table, which we did not offer"));
    }
    let base = f.byte()?;
    f.int(base, 7)?;
    let mut out = Headers::default();
    while !f.0.is_empty() {
        if out.0.len() == MAX_FIELDS {
            return Err(bad("too many"));
        }
        let first = f.byte()?;
        let (name, value) = match first {
            0xc0.. => {
                let (name, value) = f.fixed(first, 6)?;
                (name.to_string(), value.to_string())
            }
            0x40..0x80 if first & 0x10 != 0 => {
                let (name, _) = f.fixed(first, 4)?;
                let first = f.byte()?;
                (name.to_string(), f.text(first, 7)?)
            }
            0x20..0x40 => {
                let name = f.text(first, 3)?;
                let first = f.byte()?;
                (name, f.text(first, 7)?)
            }
            _ => return Err(bad("they need a dynamic table, which we did not offer")),
        };
        out.add(&name, &value);
    }
    Ok(out)
}

/// RFC 7541, appendix B: how many bits the code of each byte has (a = 5, b = 6 …), the end mark last. The
/// codes follow from that: they count up, the short ones first.
const CODE_BITS: &[u8; 257] = b"\
    isxxxxxxxtzxxzxxxxxxxxzxxxxxxxxxbffhibdgffdgdbbbaaabbbbbbbcdkbhfibccccccccccccccccccccccdcdioijbkabababbbaccbbba\
    bcbaabccccckgjixprpprrrsrssssststtrstssssqrsrsstrqprrssqsrrtqrssqqrqsrssprrrsrrsvvporsruvvvwwvtuoqvwwvwtqqvvxwww\
    ptpqrqqsrruuttvsvwvvwwwwwxwwwwwvz";

/// Per number of bits: the first code, and where its bytes begin in the list of all by code
type Codes = ([(u32, usize); 32], Vec<u16>);

fn codes() -> &'static Codes {
    static CODES: OnceLock<Codes> = OnceLock::new();
    CODES.get_or_init(|| {
        let (mut first, mut by_code, mut next) = ([(0, 0); 32], Vec::with_capacity(257), 0u32);
        for (bits, at) in first.iter_mut().enumerate() {
            next <<= 1;
            *at = (next, by_code.len());
            by_code.extend((0..257).filter(|i| usize::from(CODE_BITS[usize::from(*i)] - b'a') + 5 == bits));
            next += (by_code.len() - at.1) as u32;
        }
        (first, by_code)
    })
}

fn huffman(data: &[u8]) -> Result<Vec<u8>> {
    let (first, by_code) = codes();
    let mut out = Vec::with_capacity(data.len() * 2);
    let (mut code, mut bits) = (0u32, 0);
    for bit in data.iter().flat_map(|b| (0..8).rev().map(move |i| u32::from(b >> i & 1))) {
        (code, bits) = (code << 1 | bit, bits + 1);
        let ((low, from), (_, to)) = (first[bits], first[bits + 1]);
        if let Some(byte) = by_code[from..to].get(code.wrapping_sub(low) as usize) {
            out.push(u8::try_from(*byte).map_err(|_| bad("an end inside a text"))?);
            (code, bits) = (0, 0);
        }
    }
    // Filled up to a whole byte with ones
    if bits > 7 || code != (1 << bits) - 1 { Err(bad("a text that breaks off")) } else { Ok(out) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_and_frames() {
        for n in [0, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, (1 << 62) - 1] {
            let mut out = Vec::new();
            put_number(&mut out, n);
            assert_eq!(number(&out), Some((n, &[][..])));
            assert_eq!(number(&out[..out.len() - 1]), None);
        }
        let mut out = Vec::new();
        put_frame(&mut out, HEADERS, &[7; 100]);
        assert_eq!(frame(&out), Some((HEADERS, 100, 3)));
        assert_eq!(frame(&out[..2]), None);
    }

    #[test]
    fn headers() {
        let fields = [(":method", "POST"), (":path", "/Ask"), (":status", "200"), ("content-type", "application/x-dvzip"), ("totalbytes", "77"),
                      ("x-a-long-name-of-its-own", &*"v".repeat(500))];
        let there: Vec<(String, String)> = fields.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect();
        assert_eq!(decode(&encode(&fields)).unwrap().0, there);
        // RFC 7541, C.4.1: "www.example.com"
        let coded = [0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff];
        assert_eq!(huffman(&coded).unwrap(), b"www.example.com");
        assert!(huffman(&coded[..11]).is_err() && huffman(&[0xff; 4]).is_err());
        for bad in [&[][..], &[0], &[1, 0], &[0, 0, 0x80], &[0, 0, 0x10], &[0, 0, 0xff, 0x7f], &[0, 0, 0x51, 5, b'a'], &[0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]] {
            assert!(decode(bad).is_err(), "{bad:x?}");
        }
    }

    /// What we keep of a head is not much more than what came
    #[test]
    fn short_for_them_long_for_us() {
        let longest = (0..fixed().len()).max_by_key(|i| fixed()[*i].1.len()).unwrap();
        let same = |n: usize| {
            let mut head = vec![0, 0];
            (0..n).for_each(|_| put_int(&mut head, 0xc0, 6, longest));
            head
        };
        assert_eq!(decode(&same(MAX_FIELDS)).unwrap().0.len(), MAX_FIELDS);
        assert!(decode(&same(MAX_FIELDS + 1)).is_err());
        let one = |flags, with: u8| {
            let (mut head, len) = (vec![0, 0, 0x50], MAX_HEAD as usize / 5 * 5 - 10);
            put_int(&mut head, flags, 7, len);
            head.resize(head.len() + len, with);
            assert_eq!(decode(&head).unwrap().0.len(), 1);
            head
        };
        // The shortest code, 5 bits, and what takes two bytes in our strings
        for head in [same(MAX_HEAD as usize - 2), same(MAX_FIELDS), one(0x80, 0), one(0, 0xff)] {
            let kept = decode(&head).map_or(0, |h| {
                h.0.capacity() * size_of::<(String, String)>() + h.0.iter().map(|(n, v)| n.capacity() + v.capacity()).sum::<usize>()
            });
            assert!(kept <= 48 << 10, "{kept} bytes");
        }
    }
}
