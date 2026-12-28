// SPDX-License-Identifier: GPL-2.0-only
//! The core without a window, for the tests and for looking what it says:
//! probe '{"backend":"demo"}' prints its events; each input line is NAME JSON for it to do.

use std::io::BufRead;

fn main() {
    let options = std::env::args().nth(1).map_or(serde_json::json!({}), |o| serde_json::from_str(&o).expect("JSON options"));
    let core = awdl_ui_core::run::Core::start(options, Box::new(|event| println!("{event}")));
    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        let (name, args) = line.split_once(' ').unwrap_or((&line, "null"));
        core.call(name, serde_json::from_str(args).expect("JSON arguments"));
    }
}
