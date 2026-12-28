// SPDX-License-Identifier: GPL-2.0-only
//! The AWDL service on Windows: a named pipe with a line of JSON for each message. docs/ipc.md is
//! the description for the service's side. On Linux the same over a Unix socket, for the tests.
//!
//! Every call has a connection of its own, and so do the events: reading and writing one pipe
//! handle at the same time would block each other.

use crate::app::Msg;
use crate::run::{Service, To, thread};
use serde_json::{Value, json};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(not(target_os = "linux"))]
pub const NAME: &str = r"\\.\pipe\org.aurora.Awdl1";
const LINE_MAX: u64 = 16 << 20; // a preview picture is the biggest thing in there

trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

fn connect(path: &str) -> io::Result<Box<dyn Stream>> {
    #[cfg(unix)]
    return Ok(Box::new(std::os::unix::net::UnixStream::connect(path)?));
    #[cfg(not(unix))]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const BUSY: i32 = 231; // ERROR_PIPE_BUSY: every instance is taken, the next is being made
        // Reading and writing, without the right to offer the pipe that GENERIC_WRITE asks for: we don't have it
        const USE: u32 = 0x12019b;
        for _ in 0..40 {
            match std::fs::OpenOptions::new().access_mode(USE).open(path) {
                Err(e) if e.raw_os_error() == Some(BUSY) => std::thread::sleep(Duration::from_millis(50)),
                other => return Ok(Box::new(other?)),
            }
        }
        Err(io::Error::from_raw_os_error(BUSY))
    }
}

fn read_line(r: &mut impl BufRead) -> io::Result<Value> {
    let mut line = String::new();
    if r.by_ref().take(LINE_MAX).read_line(&mut line)? == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    serde_json::from_str(&line).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "The AWDL service said something unreadable"))
}

/// Ask, and keep the connection: some things last as long as it does
fn ask(path: &str, what: &Value) -> io::Result<(BufReader<Box<dyn Stream>>, Value)> {
    let mut stream = connect(path)?;
    stream.write_all(format!("{what}\n").as_bytes())?;
    let mut reader = BufReader::new(stream);
    let first = read_line(&mut reader)?;
    Ok((reader, first))
}

fn call(path: &str, method: &str, args: &Value) -> (Result<Value, String>, Option<BufReader<Box<dyn Stream>>>) {
    match ask(path, &json!({"call": method, "args": args})) {
        Ok((held, mut answer)) => match answer["error"].as_str() {
            Some(e) => (Err(e.into()), None),
            None => (Ok(answer["ok"].take()), Some(held)),
        },
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => {
            (Err("The AWDL service isn’t running".into()), None)
        }
        Err(e) => (Err(e.to_string()), None),
    }
}

type Browsing = Arc<Mutex<Option<BufReader<Box<dyn Stream>>>>>;

pub struct Pipe {
    path: String,
    to: To,
    line: Sender<(u64, &'static str, Value)>,
}

impl Pipe {
    pub fn start(path: &str, to: To) -> Pipe {
        let (line, calls) = channel::<(u64, &'static str, Value)>();
        let browsing: Browsing = Arc::default();
        {
            // One after the other: on and off again must arrive in this order
            let (path, to) = (path.to_string(), to.clone());
            thread("awdl-calls", move || {
                for (tag, method, args) in calls {
                    let result = if method == "Browse" {
                        let mut held = browsing.lock().unwrap();
                        *held = None;
                        if args[0] == true {
                            let (result, conn) = call(&path, method, &args);
                            *held = conn; // it looks for devices until this is closed
                            result
                        } else {
                            Ok(Value::Null)
                        }
                    } else {
                        call(&path, method, &args).0
                    };
                    if !to.send(Msg::Reply { tag, result }) {
                        return;
                    }
                }
            });
        }
        {
            let (path, to) = (path.to_string(), to.clone());
            thread("awdl-events", move || {
                let mut said = String::new();
                loop {
                    let why = match watch(&path, &to, &mut said) {
                        Ok(()) => return,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => "Its service isn’t installed, or not running.".into(),
                        Err(e) if matches!(e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe) => "It stopped.".into(),
                        Err(e) => e.to_string(),
                    };
                    if why != said && !to.send(Msg::Down(why.clone())) {
                        return;
                    }
                    said = why;
                    if to.wait(Duration::from_secs(2)) {
                        return;
                    }
                }
            });
        }
        Pipe { path: path.into(), to, line }
    }

    fn aside(&self, tag: u64, method: &'static str, args: Value) {
        let (path, to) = (self.path.clone(), self.to.clone());
        thread("awdl-send", move || {
            to.send(Msg::Reply { tag, result: call(&path, method, &args).0 });
        });
    }
}

/// Ok when the core is gone, else why there is nothing to hear
fn watch(path: &str, to: &To, said: &mut String) -> io::Result<()> {
    let (mut reader, mut first) = ask(path, &json!({"watch": true}))?;
    if let Some(e) = first["error"].as_str() {
        return Err(io::Error::other(e));
    }
    said.clear();
    if !to.send(Msg::Up(first["all"].take())) {
        return Ok(());
    }
    loop {
        let mut event = read_line(&mut reader)?;
        let Some(name) = event["signal"].as_str().map(String::from) else { continue };
        let Value::Array(args) = event["args"].take() else { continue };
        if !to.send(Msg::Signal { name, args }) {
            return Ok(());
        }
    }
}

impl Service for Pipe {
    fn call(&self, tag: u64, method: &'static str, args: &Value) {
        if method == "SendText" {
            self.aside(tag, method, args.clone());
        } else {
            let _ = self.line.send((tag, method, args.clone()));
        }
    }

    fn send_files(&self, tag: u64, peer: &str, paths: Vec<PathBuf>) {
        let paths: Vec<String> = paths.iter().map(|p| p.to_string_lossy().into()).collect();
        self.aside(tag, "SendPaths", json!([peer, paths]));
    }
}
