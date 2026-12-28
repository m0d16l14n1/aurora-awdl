// SPDX-License-Identifier: GPL-2.0-only
//! The service on Windows: a named pipe with a line of JSON for each message, as docs/ipc.md says. Elsewhere it is
//! a Unix socket, to try it.
//!
//! Every call has a connection of its own, and so do the events. A connection has a thread.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{io, thread};

use serde_json::{Value, json};

use crate::engine::Tell;
use crate::service::Service;
use crate::util::Lock;
use crate::{Error, Result};

#[cfg_attr(windows, path = "pipe/windows.rs")]
#[cfg_attr(unix, path = "pipe/unix.rs")]
mod system;

pub use system::NAME;
use system::{Client, Listener, Stream};

const LINE_MAX: usize = 16 << 20;
/// Programs that may be connected at the same time
const MAX_CLIENTS: usize = 256;
/// A program that asks has its question ready, and one that listens reads
const PATIENCE: Duration = Duration::from_secs(10);
/// So many events may wait for a program that does not read
const BEHIND: usize = 2000;
/// Between two looks at whether a listening program is still there
const LOOK: Duration = Duration::from_secs(5);

type Line = Arc<[u8]>;
type Watchers = Arc<Mutex<Vec<SyncSender<Line>>>>;

/// The pipe has its name, but nobody answers yet
pub struct Pipe {
    listener: Listener,
    watchers: Watchers,
}

fn line(v: &Value) -> Line {
    let mut text = v.to_string().into_bytes(); // it has no line ends in it: they are written as \n
    text.push(b'\n');
    text.into()
}

impl Pipe {
    pub fn open(name: &str) -> Result<Pipe> {
        Ok(Pipe { listener: Listener::new(name)?, watchers: Watchers::default() })
    }

    /// What passes on the engine's signals
    pub fn tell(&self) -> Tell {
        let watchers = self.watchers.clone();
        Box::new(move |signal, args| {
            let mut watchers = watchers.hold();
            if watchers.is_empty() {
                return;
            }
            let line = line(&json!({"signal": signal, "args": args}));
            // One that is too far behind is let go: it connects again and hears how things are then
            watchers.retain(|w| match w.try_send(line.clone()) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    log::warn!("A program does not read what we tell it: disconnected");
                    false
                }
                Err(TrySendError::Disconnected(_)) => false,
            });
        })
    }

    pub fn serve(self, service: Arc<Service>) -> Result<()> {
        let Pipe { mut listener, watchers } = self;
        let awake = service.clone();
        thread::Builder::new().name("awdl-awake".into()).spawn(move || awake.stay_awake(system::stay_awake))?;
        thread::Builder::new().name("awdl-pipe".into()).spawn(move || {
            let desk = Arc::new(Desk { service, watchers, clients: AtomicUsize::new(0) });
            loop {
                match listener.accept() {
                    Ok(stream) => desk.take(stream),
                    Err(e) => {
                        log::warn!("The pipe: {e}");
                        thread::sleep(Duration::from_secs(1));
                    }
                }
            }
        })?;
        Ok(())
    }
}

struct Desk {
    service: Arc<Service>,
    watchers: Watchers,
    clients: AtomicUsize,
}

/// One of the connected programs
struct Seat(Arc<Desk>);

impl Drop for Seat {
    fn drop(&mut self) {
        self.0.clients.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Desk {
    fn take(self: &Arc<Self>, stream: Stream) {
        self.clients.fetch_add(1, Ordering::Relaxed);
        let seat = Seat(self.clone());
        if self.clients.load(Ordering::Relaxed) > MAX_CLIENTS {
            log::warn!("Too many programs use AWDL");
            return;
        }
        let started = thread::Builder::new().name("awdl-client".into()).spawn(move || {
            if let Err(e) = seat.0.serve(&stream) {
                log::debug!("A program at the pipe: {e}"); // it went away
            }
        });
        if let Err(e) = started {
            log::warn!("A program at the pipe: {e}");
        }
    }

    fn serve(&self, stream: &Stream) -> io::Result<()> {
        let ask: Value = serde_json::from_slice(&read_line(stream)?).unwrap_or_default();
        if ask["watch"] == true {
            return self.watch(stream);
        }
        let Some(method) = ask["call"].as_str() else { return say(stream, Err(Error::bad("That is no call"))) };
        let args = ask["args"].as_array().map_or(&[][..], Vec::as_slice);
        if method == "Browse" {
            let looking = (args.first() == Some(&Value::Bool(true))).then(|| self.service.browse());
            say(stream, Ok(Value::Null))?;
            if looking.is_some() {
                while stream.read(&mut [0; 256], None)? > 0 {} // as long as it stays
            }
            return Ok(());
        }
        // The answer is only sent when the engine is free again: a program may be slow to read it
        let mut answer = Ok(Value::Null);
        match stream.client() {
            Err(e) => answer = Err(e),
            Ok(client) if method == "SendPaths" => answer = self.send(&client, args),
            Ok(client) => self.service.call(client.user(), method, args, |a| answer = a),
        }
        if let Err(e) = &answer {
            log::warn!("{method} failed: {e}");
        }
        say(stream, answer)
    }

    fn send(&self, client: &Client, args: &[Value]) -> Result<Value> {
        let [Value::String(to), Value::Array(paths)] = args else { return Err(Error::bad("SendPaths takes a device and a list of paths")) };
        let paths: Option<Vec<PathBuf>> = paths.iter().map(|p| p.as_str().map(PathBuf::from).filter(|p| p.is_absolute())).collect();
        let paths = paths.ok_or_else(|| Error::bad("Every path has to be a full one"))?;
        let files = client.open(&paths)?;
        if files.is_empty() {
            return Err(Error::bad("There is nothing to send"));
        }
        self.service.send(to, files)
    }

    /// How things are, and from there on every change
    fn watch(&self, stream: &Stream) -> io::Result<()> {
        let (tell, events) = sync_channel(BEHIND);
        self.service.engine.all(|all| {
            let _ = tell.send(line(&json!({"all": all})));
            self.watchers.hold().push(tell);
        });
        pass_on(&events, stream)
    }
}

fn pass_on(events: &Receiver<Line>, stream: &Stream) -> io::Result<()> {
    loop {
        match events.recv_timeout(LOOK) {
            Ok(line) => stream.write_all(&line, PATIENCE)?,
            Err(RecvTimeoutError::Timeout) if stream.is_open() => {}
            _ => return Ok(()),
        }
    }
}

fn say(stream: &Stream, answer: Result<Value>) -> io::Result<()> {
    let answer = match answer {
        Ok(v) => json!({"ok": v}),
        Err(e) => json!({"error": e.to_string()}),
    };
    stream.write_all(&line(&answer), PATIENCE)
}

fn read_line(stream: &Stream) -> io::Result<Vec<u8>> {
    let until = Instant::now() + PATIENCE;
    let mut all = Vec::new();
    let mut part = [0; 4096];
    loop {
        let n = stream.read(&mut part, Some(until.saturating_duration_since(Instant::now()).max(Duration::from_millis(1))))?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let end = part[..n].iter().position(|c| *c == b'\n');
        all.extend_from_slice(&part[..end.unwrap_or(n)]);
        if end.is_some() {
            return Ok(all);
        }
        if all.len() > LINE_MAX {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
    }
}

#[cfg(test)]
#[path = "pipe_tests.rs"]
mod tests;
