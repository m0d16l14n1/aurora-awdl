// SPDX-License-Identifier: GPL-2.0-only
//! What is pasted here and has to come from another device. It sends it in a request of its own, which one
//! thread puts in here while another takes it out.

use std::collections::VecDeque;
use std::io;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::{Map, Value};

#[cfg(test)]
use super::now;
use crate::util::{Lock, token_hex};

/// For the first or the next piece
pub const PATIENCE: Duration = Duration::from_secs(20);
/// Until a device is asked once more for something that has not come
pub const AGAIN: f64 = 3.0;
/// A device that has not heard it so many times never will
const TIMES: usize = 8;
/// How long the program that reads it may pause, as a film does. It goes on from there with a new request.
const PAUSE: Duration = Duration::from_secs(600);
/// Bytes that wait to be read
const LIMIT: usize = 4 << 20;

#[derive(Default)]
struct Inside {
    /// It is asked for under a new one each time: one that got lost with its answer would not be asked for
    /// again. All of them are good, until one is used.
    tickets: Vec<String>,
    told_at: Option<f64>,
    coming: bool,
    pieces: VecDeque<Vec<u8>>,
    held: usize,
    /// All of it is here, or why nothing more comes
    over: Option<Result<(), String>>,
    /// Nobody reads it any more
    closed: bool,
}

pub struct Want {
    /// What the device is told: id, kind (type, file or list), type, n, path, offset
    ask: Map<String, Value>,
    inside: Mutex<Inside>,
    changed: Condvar,
}

impl Want {
    pub fn new(ask: Map<String, Value>) -> Want {
        Want { ask, inside: Mutex::default(), changed: Condvar::new() }
    }

    fn wait<'a>(&self, inside: MutexGuard<'a, Inside>, time: Duration, going: impl FnMut(&mut Inside) -> bool) -> MutexGuard<'a, Inside> {
        self.changed.wait_timeout_while(inside, time, going).unwrap_or_else(PoisonError::into_inner).0
    }

    pub fn failed(&self) -> bool {
        matches!(self.inside.hold().over, Some(Err(_)))
    }

    /// The next piece, of up to `n` bytes; none at the end
    pub fn read(&self, n: usize) -> io::Result<Vec<u8>> {
        let mut inside = self.wait(self.inside.hold(), PATIENCE, |i| i.pieces.is_empty() && i.over.is_none());
        let Some(mut piece) = inside.pieces.pop_front() else {
            return match &inside.over {
                Some(Ok(())) => Ok(Vec::new()),
                Some(Err(why)) => Err(io::Error::other(why.clone())),
                None => {
                    inside.over = Some(Err("it does not answer".into()));
                    Err(io::Error::new(io::ErrorKind::TimedOut, "it does not answer"))
                }
            };
        };
        if piece.len() > n {
            inside.pieces.push_front(piece.split_off(n));
        }
        inside.held -= piece.len();
        self.changed.notify_all();
        Ok(piece)
    }

    pub fn read_all(&self, limit: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            match self.read(usize::MAX)? {
                piece if piece.is_empty() => return Ok(out),
                piece if out.len() + piece.len() > limit => return Err(io::Error::other("it is too large")),
                piece => out.extend(piece),
            }
        }
    }

    /// Nobody reads it any more.
    pub fn close(&self) {
        let mut inside = self.inside.hold();
        inside.closed = true;
        inside.pieces.clear();
        self.changed.notify_all();
    }

    // ------------------------------------------------------------------------------------- the other end

    /// How to ask for it, if it is time to
    pub fn question(&self, now: f64) -> Option<Value> {
        let mut inside = self.inside.hold();
        if inside.coming || inside.over.is_some() || inside.told_at.is_some_and(|at| now - at <= AGAIN) {
            return None;
        }
        if inside.tickets.len() >= TIMES {
            inside.over = Some(Err("it does not answer".into()));
            self.changed.notify_all();
            return None;
        }
        let ticket = token_hex(12);
        inside.tickets.push(ticket.clone());
        inside.told_at = Some(now);
        let mut ask = self.ask.clone();
        ask.insert("ticket".into(), ticket.into());
        Some(ask.into())
    }

    /// Here it comes. False if this is not what the ticket is for, or it is coming already.
    pub fn begin(&self, ticket: &str) -> bool {
        let mut inside = self.inside.hold();
        let ours = !inside.coming && !inside.closed && inside.over.is_none() && inside.tickets.iter().any(|t| t == ticket);
        inside.coming |= ours;
        ours
    }

    /// The connection broke before anything came: ask again.
    pub fn retry(&self) {
        let mut inside = self.inside.hold();
        (inside.coming, inside.told_at) = (false, None);
    }

    /// False if nobody reads it any more
    pub fn feed(&self, piece: Vec<u8>) -> bool {
        self.feed_within(piece, PAUSE)
    }

    fn feed_within(&self, piece: Vec<u8>, pause: Duration) -> bool {
        let full = |i: &mut Inside| i.held >= LIMIT && !i.closed && i.over.is_none();
        let mut inside = self.wait(self.inside.hold(), pause, full);
        if full(&mut inside) {
            // Whoever reads on is not to wait for more of this one
            inside.over = Some(Err("it was not read for too long".into()));
        }
        if inside.closed || inside.over.is_some() {
            return false;
        }
        if !piece.is_empty() {
            inside.held += piece.len();
            inside.pieces.push_back(piece);
        }
        self.changed.notify_all();
        true
    }

    /// Nothing more comes: that was all, or why.
    pub fn finish(&self, how: Result<(), &str>) {
        let mut inside = self.inside.hold();
        if inside.over.is_none() {
            inside.over = Some(how.map_err(str::to_string));
        }
        self.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Instant;

    fn want() -> Want {
        Want::new(Map::from_iter([("kind".into(), "file".into())]))
    }

    fn ticket(question: Option<Value>) -> String {
        let question = question.unwrap();
        assert_eq!(question["kind"], "file");
        question["ticket"].as_str().unwrap().into()
    }

    #[test]
    fn a_lost_ticket() {
        let w = want();
        let first = ticket(w.question(now()));
        assert!(w.question(now()).is_none());
        // The answer with it never arrived; and then it did
        let second = ticket(w.question(now() + 3.1));
        assert!(first != second && !w.begin("another"));
        assert!(w.begin(&first) && !w.begin(&second), "it comes once");
        assert!(w.question(now() + 100.0).is_none());
        // The connection breaks before anything has come: with another ticket, as the device uses each once
        w.retry();
        let third = ticket(w.question(now()));
        assert!(third != first && third != second && w.begin(&third));
        assert!(w.feed(b"all".to_vec()));
        w.finish(Ok(()));
        assert_eq!(w.read_all(100).unwrap(), b"all");
    }

    #[test]
    fn a_device_that_never_sends_it() {
        let w = want();
        let asked = (0..100).filter(|i| w.question(now() + 4.0 * f64::from(*i)).is_some()).count();
        assert!(asked == TIMES && w.failed() && w.read(1).is_err());
    }

    #[test]
    fn a_slow_reader() {
        let w = want();
        thread::scope(|s| {
            let sends = s.spawn(|| {
                let sent = (0..20).take_while(|_| w.feed(vec![7; 1 << 20])).count();
                w.finish(Ok(()));
                sent
            });
            thread::sleep(Duration::from_millis(100));
            assert_eq!(w.inside.hold().held, LIMIT);
            let (mut n, mut pieces) = (0, 0);
            loop {
                match w.read(300_000).unwrap().len() {
                    0 => break,
                    more => (n, pieces) = (n + more, pieces + 1),
                }
            }
            assert!(n == 20 << 20 && pieces >= 70 && sends.join().unwrap() == 20);
        });
    }

    #[test]
    fn a_long_pause() {
        let w = want();
        while w.feed_within(vec![7; 1 << 20], Duration::from_millis(20)) {}
        // What had come is still there. Then it is over at once, so that the rest is asked for
        let began = Instant::now();
        for _ in 0..4 {
            assert_eq!(w.read(1 << 20).unwrap().len(), 1 << 20);
        }
        assert_eq!(w.read(1).unwrap_err().kind(), io::ErrorKind::Other);
        assert!(began.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn ended_from_either_side() {
        // Neither of the two waits for one that is gone
        let began = Instant::now();
        for reader in [true, false] {
            let w = want();
            thread::scope(|s| {
                let fed = s.spawn(|| while w.feed(vec![0; 1 << 20]) {});
                thread::sleep(Duration::from_millis(50));
                if reader { w.close() } else { w.finish(Err("turned off")) }
                fed.join().unwrap();
            });
            assert!(reader || w.read_all(usize::MAX).unwrap_err().to_string() == "turned off");
        }
        let w = want();
        w.feed(vec![0; 100]);
        w.finish(Ok(()));
        assert!(w.read_all(99).is_err());
        assert!(began.elapsed() < Duration::from_secs(2));
    }
}
