// SPDX-License-Identifier: GPL-2.0-only AND MIT
//! What an Apple device says is on its clipboard: things, each in several types.
//!
//! It comes as an archive of objects that point at each other. Up to some 10 KB the contents are in it. For
//! more there is only a note where to fetch them (`elsewhere`), in the place where the contents would be.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};

use sha2::{Digest, Sha256};

use crate::plist::Plist;
use crate::{Error, Result};

/// All types of all things together. What people copy has some tens; the archive can point many times at one list.
const MAX_KINDS: usize = 4096;
/// Entries looked at and bytes copied while one archive is read, its contents aside: a few KB can stand for much more
const MAX_STEPS: usize = 4 << 20;

/// One type a thing can be had in
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Kind {
    pub uti: String,
    pub offset: usize,
    pub size: usize,
    pub preferred: bool,
    /// It is a file of its own, not a part of the contents
    pub file: bool,
    pub uuid: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Pasteboard {
    pub items: Vec<Vec<Kind>>,
    /// The contents of all things, one behind the other; or the note
    pub contents: Vec<u8>,
    /// How long the contents are
    pub size: usize,
    pub elsewhere: bool,
}

pub(super) struct Archive<'a> {
    objects: &'a [Plist],
    /// The steps there may still be. With none left everything looks empty.
    left: Cell<usize>,
}

impl<'a> Archive<'a> {
    /// The archive, and the object that everything else hangs on
    pub(super) fn open(archive: &'a Plist) -> Result<(Archive<'a>, &'a Plist)> {
        let bad = || Error::bad("an archive in a form we do not know");
        let objects = Archive { objects: archive.get("$objects").ok_or_else(bad)?.array(), left: Cell::new(MAX_STEPS) };
        let root = objects.at(archive.get("$top").and_then(|t| t.get("root")).ok_or_else(bad)?);
        Ok((objects, root))
    }

    fn pay(&self, steps: usize) -> bool {
        self.left.set(self.left.get().saturating_sub(steps));
        self.left.get() > 0
    }

    /// The object itself, where this only points at it
    fn at(&self, mut v: &'a Plist) -> &'a Plist {
        for _ in 0..8 {
            match v {
                Plist::Uid(n) => v = usize::try_from(*n).ok().and_then(|n| self.objects.get(n)).unwrap_or(&Plist::Null),
                Plist::Text(t) if t == "$null" => return &Plist::Null,
                _ => return v,
            }
        }
        &Plist::Null
    }

    fn get(&self, v: &'a Plist, key: &str) -> &'a Plist {
        let steps = if let Plist::Dict(d) = v { d.len() } else { 0 };
        if self.pay(steps) { v.get(key).map_or(&Plist::Null, |v| self.at(v)) } else { &Plist::Null }
    }

    fn list(&self, v: &'a Plist) -> Vec<&'a Plist> {
        let items = if let Plist::Dict(_) = v { self.get(v, "NS.objects") } else { v };
        let items = Some(items.array()).filter(|i| self.pay(i.len())).unwrap_or_default();
        items.iter().map(|v| self.at(v)).collect()
    }

    /// A dictionary, or the object that stands for one
    pub(super) fn entries(&self, v: &'a Plist) -> Vec<(&'a str, &'a Plist)> {
        let keys = self.get(v, "NS.keys");
        if *keys != Plist::Null {
            let keys = self.list(keys);
            return keys.iter().map(|k| k.text().unwrap_or_default()).zip(self.list(v)).collect();
        }
        let Plist::Dict(d) = v else { return Vec::new() };
        if !self.pay(d.len()) {
            return Vec::new();
        }
        d.iter().filter(|(k, _)| k != "$class").map(|(k, v)| (k.as_str(), self.at(v))).collect()
    }

    fn number(&self, v: &'a Plist, key: &str) -> Option<usize> {
        match self.get(v, key) {
            Plist::Null => Some(0),
            Plist::Int(n) => usize::try_from(*n).ok(),
            Plist::Bool(b) => Some(*b as usize),
            _ => None,
        }
    }
}

impl Pasteboard {
    pub fn read(data: &[u8]) -> Result<Pasteboard> {
        let archive = Plist::read(data)?;
        let (objects, root) = Archive::open(&archive)?;
        if !matches!(root, Plist::Dict(_)) {
            return Ok(Pasteboard::default()); // nothing was copied
        }
        let info = objects.get(root, "UASharedPasteboardInfoWrapperPBInfoKey");
        let extra = objects.get(root, "UASharedPasteboardInfoWrapperExtraDataKey").data();
        let size = objects.number(info, "UASharedPasteboardInfoDataSizeKey").ok_or_else(|| Error::bad("a clipboard of no size"))?;
        let mut left = MAX_KINDS;
        let mut items = Vec::new();
        for item in objects.list(objects.get(info, "UASharedPasteboardInfoItemsKey")) {
            let kinds = objects.entries(objects.get(item, "UASharedPasteboardItemInfoTypesKey"));
            left = left.checked_sub(kinds.len().max(1)).ok_or_else(|| Error::bad("a clipboard with too many types"))?;
            items.push(kinds.into_iter().filter_map(|(uti, kind)| Some(Kind {
                uti: if objects.pay(uti.len()) { uti.into() } else { return None },
                offset: objects.number(kind, "UASharedPasteboardTypeInfoOffsetKey")?,
                size: objects.number(kind, "UASharedPasteboardTypeInfoSizeKey")?,
                preferred: objects.number(kind, "UASharedPasteboardTypeInfoPrefRepKey") != Some(0),
                file: *objects.get(kind, "UASharedPasteboardTypeInfoDataFileKey") != Plist::Null,
                uuid: objects.get(objects.get(kind, "UASharedPasteboardTypeInfoUUIDKey"), "NS.uuidbytes").data()
                    .filter(|id| objects.pay(id.len())).unwrap_or_default().into(),
            })).collect());
        }
        if objects.left.get() == 0 {
            return Err(Error::bad("a clipboard with too much in it"));
        }
        Ok(Pasteboard { items, elsewhere: extra.is_some_and(|e| size > e.len()), contents: extra.unwrap_or_default().into(), size })
    }

    /// One of its things in one type. None if it does not have it, or not here.
    pub fn part(&self, item: &[Kind], uti: &str) -> Option<&[u8]> {
        let kind = item.iter().find(|k| k.uti == uti && !k.file).filter(|_| !self.elsewhere)?;
        self.contents.get(kind.offset..kind.offset.checked_add(kind.size)?)
    }

    /// The same for as long as the device holds the same copy. None if there is nothing to paste.
    ///
    /// The note where to fetch it cannot tell: the device writes a new one each time it is asked.
    pub fn generation(&self) -> Option<[u8; 32]> {
        if self.items.is_empty() {
            return None;
        }
        let mut all = Sha256::new();
        all.update([self.elsewhere as u8]);
        // Several types are often the same bytes: each part is looked at once. Nor does it take long if they
        // overlap: past this much, where a part is and all of the contents stand for it.
        let mut left = 4 * self.contents.len();
        let mut whole = false;
        let mut parts: HashMap<(usize, usize), [u8; 32]> = HashMap::new();
        for item in &self.items {
            let mut kinds: Vec<(&str, &Kind)> = item.iter().map(|k| (k.uti.as_str(), k)).collect();
            kinds.sort_by_key(|(uti, _)| *uti);
            let mut first: BTreeMap<&str, &Kind> = BTreeMap::new();
            for k in item.iter().filter(|k| !k.file) {
                first.entry(&k.uti).or_insert(k);
            }
            all.update((kinds.len() as u64).to_le_bytes());
            for (uti, k) in kinds {
                all.update((k.uti.len() as u64).to_le_bytes());
                all.update(&k.uti);
                if self.elsewhere {
                    all.update(Sha256::digest([&k.offset.to_le_bytes()[..], &k.size.to_le_bytes(), &k.uuid].concat()));
                } else {
                    all.update(first.get(uti).and_then(|k| {
                        let part = self.contents.get(k.offset..k.offset.checked_add(k.size)?)?;
                        Some(*parts.entry((k.offset, k.size)).or_insert_with(|| match left.checked_sub(part.len()) {
                            Some(less) => {
                                left = less;
                                Sha256::digest(part).into()
                            }
                            None => {
                                whole = true;
                                Sha256::digest([k.offset.to_le_bytes(), k.size.to_le_bytes()].concat()).into()
                            }
                        }))
                    }).unwrap_or([0; 32]));
                }
            }
        }
        if self.elsewhere {
            all.update((self.size as u64).to_le_bytes());
        }
        if whole {
            all.update(Sha256::digest(&self.contents));
        }
        Some(all.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist::dict;
    use std::time::Instant;

    /// `things` that all point at the same list of types; `more` are the objects from number 3 on
    fn board(things: usize, types: Plist, more: Vec<Plist>) -> Vec<u8> {
        let info = dict([("UASharedPasteboardInfoItemsKey", Plist::Array(vec![Plist::Uid(2); things])),
                         ("UASharedPasteboardInfoDataSizeKey", Plist::Int(100_000))]);
        let root = dict([("UASharedPasteboardInfoWrapperPBInfoKey", info),
                         ("UASharedPasteboardInfoWrapperExtraDataKey", Plist::Data(vec![1; 100_000]))]);
        let item = dict([("UASharedPasteboardItemInfoTypesKey", types)]);
        let objects = [vec![Plist::Text("$null".into()), root, item], more].concat();
        dict([("$objects", Plist::Array(objects)), ("$top", dict([("root", Plist::Uid(1))]))]).to_binary()
    }

    fn kind() -> Plist {
        dict([("UASharedPasteboardTypeInfoOffsetKey", Plist::Int(0)), ("UASharedPasteboardTypeInfoSizeKey", Plist::Int(100_000))])
    }

    fn archive(things: usize, kinds: usize) -> Vec<u8> {
        board(things, Plist::Dict((0..kinds).map(|n| (format!("type.{n}"), Plist::Uid(3))).collect()), vec![kind()])
    }

    #[test]
    fn many_types_stay_quick() {
        let start = Instant::now();
        let pb = Pasteboard::read(&archive(4, 1000)).unwrap();
        assert!(pb.items.iter().all(|i| i.len() == 1000) && pb.generation().is_some());
        assert!(Pasteboard::read(&archive(1000, 1000)).is_err());
        // Each type a part of its own, and nearly all of the contents
        let kinds = (0..4000).map(|n| Kind { uti: format!("type.{n}"), offset: n, size: 4_000_000 - n, ..Kind::default() }).collect();
        let mut pb = Pasteboard { items: vec![kinds], contents: vec![1; 4_000_000], size: 4_000_000, elsewhere: false };
        let before = pb.generation();
        assert_eq!(pb.generation(), before);
        pb.contents[3_999_999] = 2;
        assert_ne!(pb.generation(), before);
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
    }

    #[test]
    fn little_that_stands_for_much() {
        let start = Instant::now();
        let types = |keys: Plist, objects: Vec<Plist>| dict([("NS.keys", keys), ("NS.objects", Plist::Array(objects))]);
        let same = |n: usize, at: u64| Plist::Array(vec![Plist::Uid(at); n]);
        let few = types(same(2, 4), vec![Plist::Uid(3); 2]);
        assert_eq!(Pasteboard::read(&board(2, few, vec![kind(), "public.text".into()])).unwrap().items[1][1].uti, "public.text");
        // One long name for every type
        let long = types(same(2000, 4), vec![Plist::Uid(3); 2000]);
        assert!(Pasteboard::read(&board(1, long, vec![kind(), "x".repeat(50_000).into()])).is_err());
        // Many names, and nothing that has them
        assert!(Pasteboard::read(&board(500, types(Plist::Uid(3), Vec::new()), vec![same(100_000, 0)])).is_err());
        // A type with much in it that nobody asks for
        let Plist::Dict(mut large) = kind() else { unreachable!() };
        large.splice(..0, (0..20_000).map(|n| (n.to_string(), Plist::Null)));
        let all = types(same(2000, 4), vec![Plist::Uid(3); 2000]);
        assert!(Pasteboard::read(&board(1, all, vec![Plist::Dict(large), "x".into()])).is_err());
        // The same without anything we ask for
        let other = Plist::Dict((0..20_000).map(|n| (n.to_string(), Plist::Null)).collect());
        let all = types(same(2000, 4), vec![Plist::Uid(3); 2000]);
        assert!(Pasteboard::read(&board(1, all, vec![other, "x".into()])).is_err());
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
    }
}
