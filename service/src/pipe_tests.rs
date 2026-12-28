// SPDX-License-Identifier: GPL-2.0-only
//! The service behind the pipe, as a program sees it. There is no radio here.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};

use super::*;
use crate::engine::Options;
use crate::link::Link;
use crate::util::TempDir;

struct Awdl {
    name: String,
    service: Arc<Service>,
    dir: TempDir,
}

impl Awdl {
    fn new() -> Awdl {
        let dir = TempDir::new();
        #[cfg(unix)]
        let name = dir.path().join("pipe").to_str().unwrap().to_string();
        #[cfg(windows)]
        let name = format!(r"\\.\pipe\awdl-test-{}", crate::util::token_hex(8));
        let pipe = Pipe::open(&name).unwrap();
        let options = Options { name: "PC".into(), model: "PC".into(), port: 0, quic: false, quic_port: 0, quiet_start: Duration::ZERO, bluetooth: None,
                                neighbors: false, staging: PathBuf::new(), certificate: None, known: None, deliver: None, room: None, times: Default::default() };
        let service = Arc::new(Service::new(Link::new("no-such-one"), options, &dir.path().join("state"), pipe.tell()).unwrap());
        pipe.serve(service.clone()).unwrap();
        service.begin();
        Awdl { name, service, dir }
    }

    fn connect(&self) -> File {
        #[cfg(unix)]
        return std::os::fd::OwnedFd::from(std::os::unix::net::UnixStream::connect(&self.name).unwrap()).into();
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // As a program that is not an administrator's has to
            loop {
                match File::options().access_mode(0x12019b).open(&self.name) {
                    Err(e) if e.raw_os_error() == Some(231) => thread::sleep(Duration::from_millis(5)), // the next one is being made
                    pipe => return pipe.unwrap(),
                }
            }
        }
    }

    fn ask(&self, what: &str) -> BufReader<File> {
        let mut pipe = self.connect();
        writeln!(pipe, "{what}").unwrap();
        BufReader::new(pipe)
    }

    fn call(&self, method: &str, args: Value) -> Value {
        let mut from = self.ask(&json!({"call": method, "args": args}).to_string());
        let answer = next(&mut from);
        assert_eq!(from.read(&mut [0]).unwrap(), 0, "the connection closes after that");
        answer
    }
}

fn next(from: &mut BufReader<File>) -> Value {
    let mut line = String::new();
    from.read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

#[test]
fn calls() {
    let awdl = Awdl::new();
    assert_eq!(awdl.call("SetName", json!(["  Mein  PC "])), json!({"ok": "Mein PC"}));
    assert_eq!(awdl.call("GetState", json!([]))["ok"]["name"], "Mein PC");
    assert!(awdl.call("SetName", json!([""]))["error"].is_string());
    assert_eq!(awdl.call("SetContacts", json!([["a@example.org"]])), json!({"ok": ["a@example.org"]}));
    assert_eq!(awdl.call("Answer", json!(["o1", true])), json!({"ok": false}));
    assert_eq!(awdl.call("SetReceiveMode", json!(["everyone"]))["error"], "Argument 2 has to be a number");
    assert_eq!(awdl.call("Nonsense", json!([]))["error"], "There is no call Nonsense");
    assert_eq!(next(&mut awdl.ask("what?")), json!({"error": "That is no call"}));
    // Kept, and whose files they are: ours, but for root and the like
    let kept: Value = serde_json::from_slice(&std::fs::read(awdl.dir.path().join("state/state.json")).unwrap()).unwrap();
    assert_eq!(kept["name"], "Mein PC");
}

#[test]
fn files_to_send() {
    let awdl = Awdl::new();
    let at = |name: &str| awdl.dir.path().join(name).to_str().unwrap().to_string();
    std::fs::create_dir(at("Trip")).unwrap();
    std::fs::write(at("Trip/a"), "a").unwrap();
    let why = |args: Value| awdl.call("SendPaths", args)["error"].as_str().unwrap().to_string();
    assert_eq!(why(json!(["p1", [at("Trip"), at("Trip/a")]])), "AWDL is off"); // the files are fine
    assert!(why(json!(["p1", [at("nowhere")]])).starts_with(&at("nowhere")));
    assert_eq!(why(json!(["p1", ["Trip"]])), "Every path has to be a full one");
    assert_eq!(why(json!(["p1", []])), "There is nothing to send");
    assert!(why(json!(["p1"])).contains("list of paths"));
}

#[test]
fn a_program_that_listens() {
    let awdl = Awdl::new();
    let mut events = awdl.ask("{\"watch\": true}");
    let all = next(&mut events);
    assert_eq!(all["all"]["state"]["name"], "PC");
    for part in ["trusted", "contacts", "peers", "offers", "transfers"] {
        assert_eq!(all["all"][part], json!([]), "{part}");
    }
    awdl.call("SetName", json!(["Büro"]));
    let event = next(&mut events);
    assert_eq!((&event["signal"], &event["args"][0]["name"]), (&"StateChanged".into(), &"Büro".into()));
}

#[test]
fn looking_as_long_as_it_is_connected() {
    let awdl = Awdl::new();
    let browsing = || awdl.service.engine.state()["browsing"] == true;
    let mut one = awdl.ask("{\"call\": \"Browse\", \"args\": [true]}");
    assert_eq!(next(&mut one), json!({"ok": null}));
    assert!(browsing());
    drop(one);
    let end = Instant::now() + Duration::from_secs(20);
    while browsing() {
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn one_that_does_not_read() {
    let awdl = Awdl::new();
    let mut slow = awdl.ask("{\"watch\": true}");
    next(&mut slow);
    let name = |i: usize| format!("{i:063}");
    let (start, mut worst) = (Instant::now(), Duration::ZERO);
    for i in 0..BEHIND + 3000 {
        let one = Instant::now();
        awdl.service.engine.set_name(&name(i)).unwrap();
        worst = worst.max(one.elapsed());
    }
    assert!(worst < Duration::from_secs(2), "{worst:?} of {:?}: nobody waits for it", start.elapsed());
    let mut last = String::new();
    let mut n = 0;
    while { last.clear(); slow.read_line(&mut last).unwrap() > 0 } {
        n += 1; // what was on its way still comes, then it ends
    }
    assert!((BEHIND..BEHIND + 3000).contains(&n), "{n}");
    // It comes again, and knows how things are
    assert_eq!(next(&mut awdl.ask("{\"watch\": true}"))["all"]["state"]["name"], name(BEHIND + 2999));
}

#[test]
fn many_at_once() {
    let awdl = Awdl::new();
    thread::scope(|all| {
        for i in 0..16 {
            let awdl = &awdl;
            all.spawn(move || for n in 0..20 {
                let contact = format!("{i}-{n}@example.org");
                assert_eq!(awdl.call("SetContacts", json!([[contact]])), json!({"ok": [contact]}));
            });
        }
    });
}
