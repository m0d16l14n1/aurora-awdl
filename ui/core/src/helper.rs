// SPDX-License-Identifier: GPL-2.0-only
//! The session helper, a program that shares the clipboard and shows the second display (`aurora-awdl session`).
//! A line of JSON each way; it ends when its input is closed.

use crate::app::Msg;
use crate::run::{To, thread};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct Helper {
    input: Arc<Mutex<Option<ChildStdin>>>,
}

impl Helper {
    pub fn start(command: &[Value], to: To) -> Option<Helper> {
        let words: Vec<String> = command.iter().filter_map(|w| w.as_str().map(String::from)).collect();
        if words.is_empty() {
            return None;
        }
        let input: Arc<Mutex<Option<ChildStdin>>> = Arc::default();
        let mine = input.clone();
        thread("awdl-helper", move || {
            let mut wait = 5;
            loop {
                let began = Instant::now();
                if let Err(e) = run(&words, &mine, &to) {
                    eprintln!("aurora-awdl: {}: {e}", words[0]);
                }
                *mine.lock().unwrap() = None;
                if !to.send(Msg::Helper(json!({"t": "gone"}))) {
                    return;
                }
                wait = if began.elapsed() > Duration::from_secs(60) { 5 } else { (wait * 2).min(300) };
                if to.wait(Duration::from_secs(wait)) {
                    return;
                }
            }
        });
        Some(Helper { input })
    }

    pub fn say(&self, what: &Value) {
        if let Some(input) = &mut *self.input.lock().unwrap() {
            let _ = writeln!(input, "{what}").and_then(|_| input.flush());
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        self.input.lock().unwrap().take(); // closes it, which ends the program
    }
}

fn run(words: &[String], input: &Mutex<Option<ChildStdin>>, to: &To) -> std::io::Result<()> {
    let mut child = Command::new(&words[0]).args(&words[1..]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    *input.lock().unwrap() = child.stdin.take();
    for line in BufReader::new(child.stdout.take().unwrap()).split(b'\n') {
        let Ok(line) = line else { break };
        if let Ok(event) = serde_json::from_slice::<Value>(&line) {
            to.send(Msg::Helper(event));
        }
    }
    input.lock().unwrap().take(); // it may be there still, and is to end
    child.wait().map(|_| ())
}
