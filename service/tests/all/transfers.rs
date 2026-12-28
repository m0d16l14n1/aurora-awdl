// SPDX-License-Identifier: GPL-2.0-only
//! Transfers, over HTTPS and over HTTP/3: only how they are carried differs.

use std::net::{TcpListener, UdpSocket};
use std::time::{Duration, Instant};

use awdl::plist::Plist;
use serde_json::json;

use crate::host::*;

const SOON: Duration = Duration::from_secs(3);
const PATIENT: Duration = Duration::from_secs(10);

#[test]
fn files_arrive() {
    let mut dice = Dice(9);
    for wire in BOTH.repeat(4) {
        let (folder, paths) = some_files(&mut dice, 3_000_000);
        let side = Side::new(wire, Some(true));
        assert_eq!(send(wire, side.to, &paths, PATIENT).end(), "ok");
        let want = tree(folder.path());
        let file = |name: &str, uti: &str, dir: bool| json!({"FileName": name, "FileType": uti, "FileBomPath": format!("./{name}"), "FileIsDirectory": dir});
        assert_eq!(side.next(), Event::Ask(json!(["Phone", "iPhone", "0123456789ab", "", [
            file("Фото 1.jpg", "public.jpeg", false), file("folder", "public.folder", true), file("текст.txt", "public.plain-text", false),
        ], [], "", 0])));
        assert_eq!(side.next(), Event::Started(want.values().flatten().map(|data| data.len() as u64).sum()));
        assert_eq!(side.next(), Event::Files(["Фото 1.jpg", "folder/sub/empty", "текст.txt"].map(String::from).into()));
        assert_eq!(side.next(), Event::Ended(None));
        assert_eq!(side.tree(), want);
    }
}

#[test]
fn a_no() {
    for wire in BOTH {
        let side = Side::new(wire, Some(false));
        let (_folder, paths) = some_files(&mut Dice(10), 1000);
        assert_eq!(send(wire, side.to, &paths, PATIENT).end(), "declined");
        side.wait_for_ask();
        assert!(side.quiet() && side.tree().is_empty());
    }
}

/// What else can come, and what is said to it. Each on a connection of its own.
#[test]
fn single_requests() {
    let ask = ask_for(&[("a.bin", 10)]);
    for wire in BOTH {
        for (path, body, status, says) in [
            ("/Discover", &[][..], 200, true), ("/Discover", b"junk", 200, true), ("/Ask", &ask, 200, true), ("/Ask", &ask_for_link("https://example.org"), 200, true),
            ("/Ask", b"junk", 400, false), ("/Ask", b"bplist00", 400, false), ("/Ask", b"", 200, true), ("/Ask", &Plist::Array(vec![]).to_binary(), 400, false),
            ("/Other", b"abc", 404, false), ("/Upload", b"", 200, false), ("/Upload", b"no yes for it", 401, false),
        ] {
            let side = Side::new(wire, Some(true));
            let (got, answer) = Raw::new(wire, side.to).ask(path, body).unwrap();
            assert_eq!(got, status, "{wire:?} {path} {body:?}");
            let names = Plist::read(&answer).ok().map(|p| (p.get("ReceiverComputerName").cloned(), p.get("ReceiverModelName").cloned()));
            assert_eq!(names, says.then(|| (Some("Air Ж".into()), Some("Mac".into()))), "{wire:?} {path}");
            assert!(side.tree().is_empty());
        }
    }
}

/// An upload that broke off may be tried again, but not once the sender has asked for something else.
#[test]
fn what_is_left_of_a_yes() {
    let (files, link) = (ask_for(&[("a.bin", 10)]), ask_for_link("https://example.org"));
    let (good, junk) = (cpio(&[("a.bin", b"0123456789")]), b"junk".repeat(80));
    let (cut, long) = (&good[..good.len() - 90], [&good[..], &[0; 600]].concat());
    for wire in BOTH {
        for (script, want) in [
            (vec![&files, &junk, &good, &good], vec![200, 400, 200, 401]),
            (vec![&files, &junk, &files, &good, &link, &good], vec![200, 400, 200, 200, 200, 401]),
            (vec![&files, &cut.to_vec(), &long, &link, &good], vec![200, 400, 200, 200, 401]),
            (vec![&link, &good], vec![200, 401]),
        ] {
            let side = Side::new(wire, Some(true));
            let mut peer = Raw::new(wire, side.to);
            let got: Vec<u16> = script.iter().map(|body| {
                let path = if [&files, &link].contains(body) { "/Ask" } else { "/Upload" };
                let status = peer.status(path, body).unwrap();
                if wire == Wire::Https && status >= 400 {
                    peer = Raw::new(wire, side.to); // it hung up
                }
                status
            }).collect();
            assert_eq!(got, want, "{wire:?}");
            // Those that were let in
            for (status, _) in want.iter().zip(&script).filter(|(status, body)| **status != 401 && ![&files, &link].contains(body)) {
                assert_eq!(side.end().is_none(), *status == 200, "{wire:?}");
            }
        }
    }
}

// ------------------------------------------------------------------------------------------ in the middle of it

/// While the person at the other end thinks
#[test]
fn the_sender_gives_up() {
    for wire in BOTH {
        let side = Side::new(wire, None);
        let (_folder, paths) = some_files(&mut Dice(11), 1000);
        let sending = send(wire, side.to, &paths, PATIENT);
        side.wait_for_ask();
        let began = Instant::now();
        sending.stop.now();
        assert_eq!(sending.end(), "cancelled");
        assert_eq!(side.next(), Event::Gone);
        assert!(began.elapsed() < SOON, "{wire:?}");
    }
}

#[test]
fn the_sender_stops_in_the_middle() {
    let (_folder, paths) = big_file();
    for wire in BOTH {
        let side = Side::new(wire, Some(true));
        side.host.hold(true);
        let sending = send(wire, side.to, &paths, PATIENT);
        side.wait_for(|e| *e == Event::Started(80 << 20));
        let began = Instant::now();
        sending.stop.now();
        assert_eq!(sending.end(), "cancelled");
        side.host.hold(false);
        assert!(side.end().is_some());
        assert!(began.elapsed() < SOON, "{wire:?}");
        assert!(side.tree().is_empty());
    }
}

#[test]
fn the_receiver_cancels() {
    let (_folder, paths) = big_file();
    for wire in BOTH {
        let side = Side::new(wire, Some(true));
        side.host.hold(true);
        let sending = send(wire, side.to, &paths, PATIENT);
        side.wait_for(|e| matches!(e, Event::Started(_)));
        let began = Instant::now();
        side.host.cancel();
        side.host.hold(false);
        assert_eq!(side.end(), Some("cancelled".into()));
        assert_eq!(sending.end(), "ConnectionReset", "{wire:?}");
        assert!(began.elapsed() < SOON, "{wire:?}");
        assert!(side.tree().is_empty());
    }
}

// ----------------------------------------------------------------------------------------------- connections

/// Those that wait for nothing make room for another, those with a question do not.
#[test]
fn no_more_than_twelve_from_one() {
    for wire in BOTH {
        let side = Side::new(wire, None);
        let mut idle: Vec<_> = (0..12).map(|_| {
            let mut peer = Raw::new(wire, side.to);
            assert_eq!(peer.status("/Discover", b""), Some(200));
            peer
        }).collect();
        let mut last = Raw::new(wire, side.to);
        assert_eq!(last.status("/Discover", b""), Some(200));
        assert_eq!(idle[0].status("/Discover", b""), None, "{wire:?}");
        let mut asking: Vec<_> = (0..12).map(|_| {
            let mut peer = Raw::new(wire, side.to);
            peer.send("/Ask", &ask_for(&[("a", 1)]));
            side.wait_for_ask();
            peer
        }).collect();
        assert!(idle.iter_mut().chain([&mut last]).all(|peer| peer.status("/Discover", b"").is_none()));
        assert_eq!(Raw::try_new(wire, side.to).and_then(|mut peer| peer.status("/Discover", b"")), None);
        asking.pop();
        assert_eq!(side.next(), Event::Gone);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(Raw::new(wire, side.to).status("/Discover", b""), Some(200));
    }
}

#[test]
fn stopping_ends_every_connection() {
    for wire in BOTH {
        let mut side = Side::new(wire, None);
        let (mut idle, mut asks) = (Raw::new(wire, side.to), Raw::new(wire, side.to));
        assert_eq!(idle.status("/Discover", b""), Some(200));
        asks.send("/Ask", &ask_for(&[("a", 1)]));
        side.wait_for_ask();
        assert!(side.stop() < Duration::from_secs(1), "{wire:?}");
        assert_eq!(side.next(), Event::Gone);
        let began = Instant::now();
        assert_eq!((asks.answer(), idle.status("/Discover", b"")), (None, None));
        assert!(began.elapsed() < SOON);
    }
}

/// Nobody waits longer than they were told to.
#[test]
fn nobody_there() {
    let (tcp, udp) = (TcpListener::bind(here(0)).unwrap(), UdpSocket::bind(here(0)).unwrap());
    let (_folder, paths) = some_files(&mut Dice(12), 1000);
    for (wire, port) in [(Wire::Https, tcp.local_addr().unwrap().port()), (Wire::H3, udp.local_addr().unwrap().port())] {
        let began = Instant::now();
        assert_eq!(send(wire, here(port), &paths, Duration::from_secs(1)).end(), "TimedOut");
        assert!(began.elapsed() < SOON, "{wire:?}");
    }
}
