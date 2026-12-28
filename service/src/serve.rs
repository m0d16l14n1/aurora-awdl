// SPDX-License-Identifier: GPL-2.0-only
//! What every TCP server of ours is: a thread that takes connections, one for each connection, a limit to
//! how many there are, and an end that ends those that are open as well.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use socket2::{Domain, Socket, Type};

use crate::Result;
use crate::sock::{self, Stop};
use crate::util::Lock;

/// One conversation, from its first byte to its last
type Talk = Box<dyn Fn(TcpStream, &Arc<Place>) -> Result<()> + Send + Sync>;

struct Shared {
    talk: Talk,
    places: Arc<Places>,
    closing: AtomicBool,
}

/// Until it is stopped or dropped
pub struct Server {
    shared: Arc<Shared>,
    #[cfg(unix)]
    listener: TcpListener,
    addr: SocketAddr,
    thread: Option<JoinHandle<()>>,
}

/// Give memory back once it is free, for a program that runs for days. By itself glibc keeps an arena per
/// thread, and in them what big requests left: 64 strangers could add 100 MB to that again and again.
pub fn give_memory_back() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: it only sets two numbers of the allocator
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 256 << 10);
        libc::mallopt(libc::M_ARENA_MAX, 2);
    }
}

/// A listener on this address. What it accepts inherits what `tune` sets.
pub fn listen(addr: SocketAddr, tune: impl FnOnce(&Socket)) -> io::Result<TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    // Not on Windows: there it would let another program take the port over
    #[cfg(unix)]
    sock.set_reuse_address(true)?;
    tune(&sock);
    sock.bind(&addr.into())?;
    sock.listen(32)?;
    Ok(sock.into())
}

/// The same, or on another port if this one is taken
pub fn listen_near(mut addr: SocketAddr, tune: impl Fn(&Socket)) -> io::Result<TcpListener> {
    match listen(addr, &tune) {
        Err(e) if addr.port() != 0 && e.kind() == io::ErrorKind::AddrInUse => {
            log::info!("Port {} is taken: using another one", addr.port());
            addr.set_port(0);
            listen(addr, tune)
        }
        other => other,
    }
}

impl Server {
    /// `name` is the one of its thread
    pub fn start(name: &str, listener: TcpListener, places: Places, talk: impl Fn(TcpStream, &Arc<Place>) -> Result<()> + Send + Sync + 'static) -> Result<Server> {
        let addr = listener.local_addr()?;
        let shared = Arc::new(Shared { talk: Box::new(talk), places: Arc::new(places), closing: AtomicBool::new(false) });
        let (l, s) = (listener.try_clone()?, shared.clone());
        let thread = thread::Builder::new().name(name.into()).spawn(move || accept(&l, &s))?;
        Ok(Server {
            shared, addr, thread: Some(thread),
            #[cfg(unix)]
            listener,
        })
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Stop taking connections and end those that are open
    pub fn stop(&mut self) {
        let Some(thread) = self.thread.take() else { return };
        self.shared.closing.store(true, Ordering::Release);
        #[cfg(unix)] // wakes the thread that waits for the next connection
        let _ = socket2::SockRef::from(&self.listener).shutdown(std::net::Shutdown::Both);
        self.shared.places.close();
        let _ = thread.join();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept(listener: &TcpListener, shared: &Arc<Shared>) {
    let closing = || shared.closing.load(Ordering::Acquire);
    while !closing() {
        if !matches!(sock::readable(listener, None, &closing), Ok(true)) || closing() {
            continue;
        }
        let (sock, addr) = match listener.accept() {
            Ok(new) => new,
            Err(e) => {
                if !closing() && !matches!(e.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted) {
                    log::warn!("Taking a connection failed: {e}");
                    thread::sleep(Duration::from_millis(100)); // out of descriptors, most likely
                }
                continue;
            }
        };
        // A listener for both kinds of addresses writes an IPv4 one as ::ffff:192.0.2.1
        let remote = addr.ip().to_canonical().to_string();
        let Some(place) = Place::take(&shared.places, &remote).map(Arc::new) else { continue };
        let shared = shared.clone();
        let run = move || {
            if let Err(e) = place.stop.watch(&sock).map_err(Into::into).and_then(|()| (shared.talk)(sock, &place)) {
                log::debug!("connection from {} ended: {e}", place.remote);
            }
        };
        if let Err(e) = thread::Builder::new().name("awdl-conn".into()).spawn(run) {
            log::warn!("No thread for a connection: {e}");
        }
    }
}

/// The connections that are open, and how many there may be. Each costs us something; one peer must not be
/// able to use them all up, nor many that say nothing. When all are taken, the one that has been idle for
/// the longest time makes room.
pub struct Places {
    open: Mutex<Open>,
    all: usize,
    per_peer: usize,
}

#[derive(Default)]
struct Open {
    taken: HashMap<u64, Taken>,
    last: u64,
    closed: bool,
}

struct Taken {
    remote: String,
    stop: Arc<Stop>,
    /// So many reasons to keep it
    busy: usize,
    /// Since when there is none
    since: Instant,
}

impl Places {
    pub fn new(all: usize, per_peer: usize) -> Places {
        Places { open: Mutex::default(), all, per_peer }
    }

    /// End those that are open; there are no more places from here on.
    fn close(&self) {
        let stops: Vec<_> = {
            let mut open = self.open.hold();
            open.closed = true;
            open.taken.values().map(|t| t.stop.clone()).collect()
        };
        stops.iter().for_each(|stop| stop.now());
    }
}

impl Default for Places {
    fn default() -> Places {
        Places::new(64, 12)
    }
}

/// One of the connections we allow; given back when dropped
pub struct Place {
    places: Arc<Places>,
    number: u64,
    pub remote: String,
    /// Ends the connection. Whoever has the place sees to that.
    pub stop: Arc<Stop>,
}

impl Place {
    pub fn take(places: &Arc<Places>, remote: &str) -> Option<Place> {
        let stop = Arc::new(Stop::default());
        let mut open = places.open.hold();
        if open.closed {
            return None;
        }
        let mine = open.taken.values().filter(|t| t.remote == remote).count();
        let mut gone = None;
        if mine >= places.per_peer || open.taken.len() >= places.all {
            let may_go = |t: &Taken| t.busy == 0 && (mine < places.per_peer || t.remote == remote);
            let idle = open.taken.iter().filter(|(_, t)| may_go(t)).min_by_key(|(_, t)| t.since).map(|(number, _)| *number);
            let Some(idle) = idle else {
                log::warn!("Refused a connection from {remote}: {mine} open from it, {} in all", open.taken.len());
                return None;
            };
            gone = open.taken.remove(&idle);
        }
        open.last += 1;
        let number = open.last;
        open.taken.insert(number, Taken { remote: remote.into(), stop: stop.clone(), busy: 0, since: Instant::now() });
        drop(open);
        if let Some(t) = gone {
            log::info!("Closing a connection from {}, idle for {:.0} s, for a new one from {remote}", t.remote, t.since.elapsed().as_secs_f64());
            t.stop.now();
        }
        Some(Place { places: places.clone(), number, remote: remote.into(), stop })
    }

    /// The other side has just said something
    pub fn heard(&self) {
        if let Some(t) = self.places.open.hold().taken.get_mut(&self.number) {
            t.since = Instant::now();
        }
    }

    /// For how long nobody has had a use for the connection
    pub fn idle(&self) -> Duration {
        match self.places.open.hold().taken.get(&self.number) {
            Some(t) if t.busy > 0 => Duration::ZERO,
            Some(t) => t.since.elapsed(),
            None => Duration::MAX, // it had to make room
        }
    }

    /// The connection is needed for as long as this is there
    pub fn busy(&self) -> Busy {
        if let Some(t) = self.places.open.hold().taken.get_mut(&self.number) {
            t.busy += 1;
        }
        Busy { places: self.places.clone(), number: self.number }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.places.open.hold().taken.remove(&self.number);
    }
}

/// See `Place::busy`
pub struct Busy {
    places: Arc<Places>,
    number: u64,
}

impl Drop for Busy {
    fn drop(&mut self) {
        if let Some(t) = self.places.open.hold().taken.get_mut(&self.number) {
            t.busy -= 1;
            t.since = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_makes_room() {
        let places = Arc::new(Places::new(4, 2));
        let take = |remote| Place::take(&places, remote);
        let a = [take("a").unwrap(), take("a").unwrap()];
        let working = a[0].busy();
        thread::sleep(Duration::from_millis(5));
        assert!(a[0].idle().is_zero() && a[1].idle() >= Duration::from_millis(5));
        let third = take("a").unwrap(); // instead of the idle one of its own
        assert!((!a[0].stop.is_set(), a[1].stop.is_set(), !third.stop.is_set()) == (true, true, true));
        let more = third.busy();
        assert!(take("a").is_none(), "both are busy");
        drop(a); // that they are over changes nothing for the third
        drop(working);
        assert!(!third.stop.is_set());
        let (b, c, d) = (take("b").unwrap(), take("c").unwrap(), take("d").unwrap());
        b.heard();
        let e = take("e").unwrap();
        assert_eq!([&third, &b, &c, &d, &e].map(|p| p.stop.is_set()), [false, false, true, false, false]);
        drop(more);
        places.close();
        assert!(third.stop.is_set() && e.stop.is_set() && take("f").is_none());
    }
}
