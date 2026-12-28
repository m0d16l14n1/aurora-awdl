// SPDX-License-Identifier: GPL-2.0-only
//! What every TCP server of ours is: a thread that takes connections, one for each connection, a limit to
//! how many there are, and an end that ends those that are open as well.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use socket2::{Domain, Socket, Type};

use crate::Result;
use crate::sock::{self, Stop};
use crate::util::Lock;

/// One conversation, from its first byte to its last: the connection, what ends it, and who it is with
type Talk = Box<dyn Fn(TcpStream, Arc<Stop>, &str) -> Result<()> + Send + Sync>;

struct Shared {
    talk: Talk,
    places: Arc<Places>,
    open: Mutex<HashMap<u64, Arc<Stop>>>,
    next: AtomicU64,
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

impl Server {
    /// `name` is the one of its thread
    pub fn start(name: &str, listener: TcpListener, places: Places, talk: impl Fn(TcpStream, Arc<Stop>, &str) -> Result<()> + Send + Sync + 'static) -> Result<Server> {
        let addr = listener.local_addr()?;
        let shared = Arc::new(Shared {
            talk: Box::new(talk), places: Arc::new(places), open: Mutex::default(), next: AtomicU64::new(0), closing: AtomicBool::new(false),
        });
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
        for stop in self.shared.open.hold().values() {
            stop.now();
        }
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
        let Some(place) = Place::take(&shared.places, &remote) else { continue };
        let shared = shared.clone();
        let run = move || {
            if let Err(e) = connection(&shared, sock, &place.remote) {
                log::debug!("connection from {} ended: {e}", place.remote);
            }
        };
        if let Err(e) = thread::Builder::new().name("awdl-conn".into()).spawn(run) {
            log::warn!("No thread for a connection: {e}");
        }
    }
}

fn connection(shared: &Shared, sock: TcpStream, remote: &str) -> Result<()> {
    let stop = Arc::new(Stop::default());
    stop.watch(&sock)?;
    let id = shared.next.fetch_add(1, Ordering::Relaxed);
    shared.open.hold().insert(id, stop.clone());
    struct Listed<'a>(&'a Shared, u64);
    impl Drop for Listed<'_> {
        fn drop(&mut self) {
            self.0.open.hold().remove(&self.1);
        }
    }
    let _listed = Listed(shared, id);
    if shared.closing.load(Ordering::Acquire) {
        return Ok(()); // stop() may have gone through the list before we were in it
    }
    (shared.talk)(sock, stop, remote)
}

/// The connections that are open, by address, and how many there may be. Each is a thread; one peer must
/// not be able to use them all up.
pub struct Places {
    taken: Mutex<HashMap<String, usize>>,
    all: usize,
    per_peer: usize,
}

impl Places {
    pub fn new(all: usize, per_peer: usize) -> Places {
        Places { taken: Mutex::default(), all, per_peer }
    }
}

impl Default for Places {
    fn default() -> Places {
        Places::new(64, 12)
    }
}

/// One of the connections we allow; given back when dropped
pub(crate) struct Place {
    places: Arc<Places>,
    pub remote: String,
}

impl Place {
    pub fn take(places: &Arc<Places>, remote: &str) -> Option<Place> {
        let mut count = places.taken.hold();
        let (mine, all) = (count.get(remote).copied().unwrap_or(0), count.values().sum::<usize>());
        if mine >= places.per_peer || all >= places.all {
            log::warn!("Refused a connection from {remote}: {mine} open from it, {all} in all");
            return None;
        }
        count.insert(remote.into(), mine + 1);
        Some(Place { places: places.clone(), remote: remote.into() })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut count = self.places.taken.hold();
        if let Some(n) = count.get_mut(&self.remote) {
            *n -= 1;
            if *n == 0 {
                count.remove(&self.remote);
            }
        }
    }
}
