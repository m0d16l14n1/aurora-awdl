// SPDX-License-Identifier: GPL-2.0-only
//! A copied file, or a copied folder, of another device, for the mount

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

use indexmap::{IndexMap, IndexSet};
use serde_json::{Map, Value, json};

use super::copy::{Item, MAX_LIST, split_path};
use super::mount::{Entry, Kind, Stream};
use super::want::Want;
use crate::util::Lock;

/// With each small file that is read, so many of the next ones are asked for as well: whoever copies a folder
/// reads its files one after the other, and for a small one the question takes longer than the answer.
const AHEAD: usize = 16;
const SMALL: u64 = 1 << 20;
/// For the list of what is in a folder
const MAX_NAMES: usize = 32 << 20;

/// A device that can be asked for something
pub trait Source: Send + Sync {
    /// An error if it is not there
    fn ask(&self, question: Map<String, Value>) -> io::Result<Arc<Want>>;
    /// Nobody needs it any more.
    fn forget(&self, want: &Arc<Want>);
}

/// What is asked for, until this is dropped
pub struct Asked {
    source: Arc<dyn Source>,
    want: Arc<Want>,
}

impl Asked {
    pub fn new(source: &Arc<dyn Source>, question: Map<String, Value>) -> io::Result<Asked> {
        Ok(Asked { source: source.clone(), want: source.ask(question)? })
    }

    pub fn all(&self, limit: usize) -> io::Result<Vec<u8>> {
        self.want.read_all(limit)
    }
}

impl Stream for Asked {
    fn read(&mut self, n: usize) -> io::Result<Vec<u8>> {
        self.want.read(n)
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        self.want.close();
        self.source.forget(&self.want);
    }
}

/// What the other device says about a file. The path is set by the caller.
fn item(f: &Value, path: String) -> Item {
    let number = |key| f.get(key).and_then(|n| n.as_i64().or_else(|| n.as_f64().map(|n| n as i64))).unwrap_or(0);
    let dir = f.get("dir").and_then(Value::as_bool).unwrap_or(false);
    Item { path, size: number("size").max(0) as u64, mtime: number("mtime"), dir }
}

struct Listing {
    folders: HashMap<String, Vec<Item>>,
    /// The small files, in the order in which they are read
    small: IndexSet<String>,
}

/// One of the copied files, or a copied folder: the list of what is in it is asked for once.
pub struct Tree {
    source: Arc<dyn Source>,
    copy: String,
    n: usize,
    listing: Mutex<Option<Arc<Listing>>>,
    early: Mutex<IndexMap<String, Asked>>,
}

impl Tree {
    /// File `n` of this copy, as the other device describes it. None if it has no usable name.
    pub fn top(source: Arc<dyn Source>, copy: &str, n: usize, f: &Value) -> Option<Entry> {
        let name = f.get("name").and_then(Value::as_str).filter(|name| split_path(name).is_some_and(|parts| parts.len() == 1))?;
        let tree = Arc::new(Tree { source, copy: copy.into(), n, listing: Mutex::default(), early: Mutex::default() });
        Some(tree.entry(name, &item(f, String::new())))
    }

    /// A folder goes by its path in the copied one, and that itself has an empty one
    fn entry(self: &Arc<Self>, name: &str, item: &Item) -> Entry {
        let (tree, path) = (self.clone(), item.path.clone());
        let kind = if item.dir {
            Kind::Folder(Arc::new(move || tree.inside(&path)))
        } else {
            Kind::File(Arc::new(move |offset| Ok(Box::new(tree.open(&path, offset)?))))
        };
        Entry { name: name.into(), size: item.size, mtime: item.mtime, kind }
    }

    fn question(&self, kind: &str, more: Value) -> Map<String, Value> {
        let mut out = Map::from_iter([("id".into(), self.copy.clone().into()), ("n".into(), self.n.into()), ("kind".into(), kind.into())]);
        if let Value::Object(more) = more {
            out.extend(more);
        }
        out
    }

    fn list(&self) -> io::Result<Arc<Listing>> {
        let mut kept = self.listing.hold();
        if let Some(listing) = &*kept {
            return Ok(listing.clone());
        }
        let raw = Asked::new(&self.source, self.question("list", json!({})))?.all(MAX_NAMES)?;
        let msg: Value = serde_json::from_slice(&raw)?;
        let files = msg.get("files").and_then(Value::as_array).ok_or_else(|| io::Error::other("it sent no list"))?;
        let mut listing = Listing { folders: HashMap::new(), small: IndexSet::new() };
        for f in files.iter().take(MAX_LIST) {
            let Some(path) = f.get("path").and_then(Value::as_str).filter(|path| split_path(path).is_some()) else { continue };
            let item = item(f, path.into());
            if !item.dir && (1..=SMALL).contains(&item.size) {
                listing.small.insert(path.into());
            }
            listing.folders.entry(path.rsplit_once('/').map_or("", |(folder, _)| folder).into()).or_default().push(item);
        }
        Ok(kept.insert(Arc::new(listing)).clone())
    }

    fn inside(self: &Arc<Self>, folder: &str) -> io::Result<Vec<Entry>> {
        let listing = self.list()?;
        let items = listing.folders.get(folder).map(Vec::as_slice).unwrap_or_default();
        Ok(items.iter().map(|item| self.entry(item.path.rsplit('/').next().unwrap_or_default(), item)).collect())
    }

    fn ask(&self, path: &str, offset: u64) -> io::Result<Asked> {
        Asked::new(&self.source, self.question("file", json!({"path": path, "offset": offset})))
    }

    fn open(&self, path: &str, offset: u64) -> io::Result<Asked> {
        let early = self.early.hold().shift_remove(path).filter(|asked| offset == 0 && !asked.want.failed());
        let asked = early.map_or_else(|| self.ask(path, offset), Ok)?;
        let listing = self.listing.hold().clone();
        if let Some(small) = listing.as_ref().map(|l| &l.small) && offset == 0 && let Some(i) = small.get_index_of(path) {
            let mut early = self.early.hold();
            for next in small.iter().skip(i + 1).take(AHEAD) {
                if !early.contains_key(next) && let Ok(asked) = self.ask(next, 0) {
                    early.insert(next.clone(), asked);
                }
            }
            while early.len() > 2 * AHEAD {
                early.shift_remove_index(0);
            }
        }
        Ok(asked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clip::now;
    use std::thread;
    use std::time::Duration;

    /// Answers at once, with what the path is, or not at all for one that is called "gone"
    #[derive(Default)]
    struct Device {
        asked: Mutex<Vec<String>>,
        open: Mutex<Vec<Arc<Want>>>,
    }

    impl Source for Device {
        fn ask(&self, question: Map<String, Value>) -> io::Result<Arc<Want>> {
            let (kind, path) = (question["kind"].as_str().unwrap().to_string(), question.get("path").and_then(Value::as_str).unwrap_or_default().to_string());
            assert_eq!((&question["id"], &question["n"]), (&json!("c1"), &json!(3)));
            self.asked.hold().push(format!("{kind} {path} {}", question.get("offset").unwrap_or(&json!(0))));
            let want = Arc::new(Want::new(question));
            self.open.hold().push(want.clone());
            assert!(want.begin(want.question(now()).unwrap()["ticket"].as_str().unwrap()));
            if path.ends_with("gone") {
                want.finish(Err("it is no longer there"));
                return Ok(want);
            }
            want.feed(if kind == "list" { self.list() } else { path.into_bytes() });
            want.finish(Ok(()));
            Ok(want)
        }

        fn forget(&self, want: &Arc<Want>) {
            self.open.hold().retain(|w| !Arc::ptr_eq(w, want));
        }
    }

    impl Device {
        fn list(&self) -> Vec<u8> {
            let mut files = vec![json!({"path": "sub", "dir": true}), json!({"path": "sub/x", "size": 5, "mtime": 7.9}), json!({"path": "../out", "size": 1}),
                                 json!({"path": 7}), json!([]), json!({"path": "large", "size": 5_000_000}), json!({"path": "empty", "size": -4})];
            files.extend((0..60).map(|i| json!({"path": format!("n{i}"), "size": 10})));
            json!({"files": files}).to_string().into_bytes()
        }
    }

    fn list(entry: &Entry) -> Vec<Entry> {
        let Kind::Folder(list) = &entry.kind else { panic!("{}", entry.name) };
        list().unwrap()
    }

    fn read(entry: &Entry, offset: u64) -> io::Result<Vec<u8>> {
        let Kind::File(open) = &entry.kind else { panic!("{}", entry.name) };
        open(offset)?.read(100)
    }

    #[test]
    fn a_folder_elsewhere() {
        let device = Arc::new(Device::default());
        let top = Tree::top(device.clone(), "c1", 3, &json!({"name": "Folder", "dir": true, "mtime": 5})).unwrap();
        assert!(device.asked.hold().is_empty(), "nothing is asked before somebody looks");
        let all = list(&top);
        let find = |name: &str| all.iter().find(|e| e.name == name).unwrap();
        assert_eq!((all.len(), find("empty").size, find("large").size), (63, 0, 5_000_000));
        let inner = list(find("sub"));
        assert_eq!((inner[0].name.as_str(), inner[0].size, inner[0].mtime), ("x", 5, 7));
        assert_eq!(*device.asked.hold(), ["list  0"]);

        // One small file after the other: each is asked for once, before it is needed
        assert_eq!(read(&inner[0], 0).unwrap(), b"sub/x");
        assert_eq!(device.asked.hold().len(), 1 + 1 + AHEAD);
        for i in 0..60 {
            assert_eq!(read(find(&format!("n{i}")), 0).unwrap(), format!("n{i}").as_bytes());
        }
        assert_eq!(device.asked.hold().len(), 1 + 61);
        // One that goes on in the middle is another one
        assert_eq!(read(find("large"), 77).unwrap(), b"large");
        assert_eq!(device.asked.hold().last().unwrap(), "file large 77");
        // Here and there: no more than some of them are kept
        for i in [0, 40, 20, 59, 5] {
            read(find(&format!("n{i}")), 0).unwrap();
        }
        assert!(device.open.hold().len() <= 2 * AHEAD);
        drop((all, inner, top));
        assert!(device.open.hold().is_empty(), "nothing is left over");
    }

    #[test]
    fn one_file() {
        let device = Arc::new(Device::default());
        for name in ["", "a/b", "..", "."] {
            assert!(Tree::top(device.clone(), "c1", 3, &json!({"name": name})).is_none());
        }
        assert!(Tree::top(device.clone(), "c1", 3, &json!({"size": 1})).is_none());
        let top = Tree::top(device.clone(), "c1", 3, &json!({"name": "a.txt", "size": 1e300, "mtime": "x"})).unwrap();
        assert_eq!((top.size, top.mtime), (i64::MAX as u64, 0));
        let (one, other) = (top.clone(), top);
        thread::spawn(move || read(&one, 0).unwrap()).join().unwrap();
        read(&other, 3).unwrap();
        assert_eq!(*device.asked.hold(), ["file  0", "file  3"]);
        thread::sleep(Duration::from_millis(1));
        assert!(device.open.hold().is_empty());
    }
}
