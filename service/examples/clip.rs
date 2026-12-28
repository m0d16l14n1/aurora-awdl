// SPDX-License-Identifier: GPL-2.0-only
//! For the tests: a shared clipboard without a desktop. The argument is JSON: {"folder", "mount", "port", "lan"}.
//! Each line on standard input is a call with an id, and gets one line with that id. What happens comes in
//! lines with "event". tests/test_clip_rust.py puts the helper of a Mac at the other end.

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{BufRead, Write};
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use awdl::clip::share::Network;
    use awdl::clip::{Board, Content, Latest, Selection, Share, Told, lan, now};
    use awdl::util::{Lock, base64, unbase64};
    use awdl::{Error, Result};
    use serde_json::{Value, json};

    fn say(v: Value) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{v}").and_then(|()| out.flush());
    }

    #[derive(Default)]
    struct Desk(Mutex<(Selection, Content)>);

    impl Desk {
        fn put(&self, content: Content) -> Selection {
            let mut sel = Selection::default();
            (sel.mimes, sel.at) = (content.keys().cloned().collect(), now());
            *self.0.hold() = (sel.clone(), content);
            sel
        }
    }

    impl Board for Desk {
        fn selection(&self) -> Selection {
            self.0.hold().0.clone()
        }

        fn read(&self, sel: &Selection, mime: &str, limit: usize, _: Duration) -> Option<Vec<u8>> {
            let data = {
                let desk = self.0.hold();
                if desk.0.at != sel.at {
                    return None;
                }
                desk.1.get(mime)?.clone()
            };
            data.get().ok().map(|raw| raw.to_vec()).filter(|raw| raw.len() <= limit)
        }

        fn offer(&self, content: Content) -> Result<String> {
            self.put(content);
            Ok("t".into())
        }
    }

    struct Ear;

    impl Told for Ear {
        fn copied(&self, who: &str, what: &str) {
            say(json!({"event": ["copied", who, what]}));
        }
        fn notice(&self, text: &str) {
            say(json!({"event": ["notice", text]}));
        }
        fn pair(&self, name: &str, digits: &str) {
            say(json!({"event": ["pair", name, digits]}));
        }
        fn pair_end(&self, name: Option<&str>, why: &str) {
            say(json!({"event": ["pair_end", name, why]}));
        }
    }

    fn call(share: &Share, desk: &Desk, latest: &Latest, q: &Value) -> Result<Value> {
        let text = |key: &str| q[key].as_str().unwrap_or_default();
        match text("op") {
            "start" => share.start(),
            "stop" => share.stop(),
            "open" => share.open_pairing(Duration::from_secs_f64(q["time"].as_f64().unwrap()))?,
            "close" => share.close_pairing(),
            "answer" => share.answer(q["same"] == true),
            "remove" => return Ok(share.remove(text("device")).into()),
            "state" => return Ok(json!({"running": share.running(), "error": share.error(), "port": share.port()})),
            "devices" => {
                let one = |d: awdl::clip::Device| json!({"id": d.id, "name": d.name, "kind": d.kind, "online": d.online});
                return Ok(share.devices().into_iter().map(one).collect());
            }
            // The user copies something, or it comes from a device of another kind
            "copy" => {
                let content = q["content"].as_object().unwrap().iter()
                    .map(|(mime, raw)| (mime.clone(), unbase64(raw.as_str().unwrap()).unwrap().into())).collect();
                let sel = desk.put(content);
                latest.copied(sel.at);
                if q["other"] != true {
                    share.local_change(&sel);
                }
            }
            "types" => return Ok(json!(desk.0.hold().0.mimes)),
            "read" => {
                let data = desk.0.hold().1.get(text("mime")).cloned();
                return Ok(data.map(|data| data.get()).transpose()?.map(|raw| base64(&raw)).into());
            }
            _ => return Err(Error::bad("no such call")),
        }
        Ok(Value::Null)
    }

    pub fn main() {
        let args: Value = serde_json::from_str(&std::env::args().nth(1).unwrap()).unwrap();
        let path = |key: &str| Path::new(args[key].as_str().unwrap()).to_path_buf();
        let near = args["lan"] == true;
        let net = Network {
            port: args["port"].as_u64().unwrap() as u16,
            name: Box::new(|| "desk".into()),
            lan: Box::new(move || if near { lan::lan() } else { None }),
        };
        let (desk, latest) = (Arc::new(Desk::default()), Arc::new(Latest::default()));
        let share = Share::with(&path("folder"), desk.clone(), latest.clone(), &path("mount"), Arc::new(Ear), net);
        // Each call in a thread of its own: some wait for others
        thread::scope(|scope| {
            for line in std::io::stdin().lock().lines().map_while(std::result::Result::ok) {
                let (share, desk, latest) = (&share, &desk, &latest);
                scope.spawn(move || {
                    let q: Value = serde_json::from_str(&line).unwrap();
                    say(match call(share, desk, latest, &q) {
                        Ok(v) => json!({"id": q["id"], "ok": v}),
                        Err(e) => json!({"id": q["id"], "error": e.to_string()}),
                    });
                });
            }
        });
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    linux::main();
}
