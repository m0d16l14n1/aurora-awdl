// SPDX-License-Identifier: GPL-2.0-only
//! What the Bluetooth adapter hears from Apple devices, one frame per line. Needs root.
//!   heard ADAPTER SECONDS [search]     without "search" it only listens in on what others search for

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use awdl::ble::{Frame, Nearby, Wake};
use awdl::bluez::Listener;
use awdl::util::hex;

struct Print;

impl Nearby for Print {
    fn wake(&self, _: &Wake) {
        println!("wake");
    }
    fn frame(&self, frame: &Frame) {
        println!("{} {}", frame.name(), hex(&frame.body));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let number = |i: usize| args.get(i).and_then(|a| a.parse::<u16>().ok()).expect("heard ADAPTER SECONDS [search]");
    let listener = Listener::start(number(0), args.get(2).is_some_and(|a| a == "search"), Arc::new(Print)).expect("cannot listen");
    std::thread::sleep(Duration::from_secs(number(1).into()));
    let before = std::time::Instant::now();
    drop(listener);
    eprintln!("stopped in {:?}", before.elapsed());
    std::io::stdout().flush().unwrap();
}
