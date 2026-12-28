// SPDX-License-Identifier: GPL-2.0-only
//! Sockets for AWDL: a link that hops channels, so packets come in bursts with gaps between them, round
//! trips swing from 1 to some 200 ms, and now and then nothing passes for seconds.

use std::io;
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use socket2::{Domain, SockRef, Socket, Type};

use crate::util::Lock;

pub const BUFFER: usize = 8 << 20;
/// Unsent bytes a connection takes in advance: enough to fill a burst, little enough that progress and
/// cancelling follow what really went out
const UNSENT: usize = 1 << 20;
const DEAD_PEER: Duration = Duration::from_secs(120);

/// Ends what a connection is doing, from any thread
#[derive(Default)]
pub struct Stop {
    set: AtomicBool,
    how: Mutex<Option<Box<dyn Fn() + Send>>>,
}

impl Stop {
    pub fn now(&self) {
        self.set.store(true, Ordering::Release);
        if let Some(how) = &*self.how.hold() {
            how();
        }
    }

    pub fn is_set(&self) -> bool {
        self.set.load(Ordering::Acquire)
    }

    /// From here on `now` ends this connection too
    pub fn watch(&self, sock: &TcpStream) -> io::Result<()> {
        let sock = sock.try_clone()?;
        self.by(move || {
            let _ = sock.shutdown(Shutdown::Both);
        })
    }

    /// `now` is to do this from here on. An error if it was called already.
    pub fn by(&self, how: impl Fn() + Send + 'static) -> io::Result<()> {
        *self.how.hold() = Some(Box::new(how));
        if self.is_set() { Err(cancelled()) } else { Ok(()) }
    }

    /// The connection is over: let go of it
    pub fn forget(&self) {
        *self.how.hold() = None;
    }
}

pub fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "cancelled")
}

/// How long to wait in one go. Linux wakes a waiting thread when `Stop` shuts its connection; that
/// Windows does is written nowhere, so there we look every now and then.
fn slice(left: Option<Duration>) -> Option<Duration> {
    const LOOK: Duration = Duration::from_millis(500);
    if cfg!(windows) { Some(left.map_or(LOOK, |l| l.min(LOOK))) } else { left }
}

/// Wait until there is something to read (or the end, or an error). False: not in this time, or `stop`.
pub fn readable<S: Pollable>(sock: &S, timeout: Option<Duration>, stop: &dyn Fn() -> bool) -> io::Result<bool> {
    wait(sock, For::Reading, timeout, stop)
}

fn wait<S: Pollable>(sock: &S, what: For, timeout: Option<Duration>, stop: &dyn Fn() -> bool) -> io::Result<bool> {
    let end = timeout.map(|t| Instant::now() + t);
    loop {
        let left = end.map(|e| e.saturating_duration_since(Instant::now()));
        if poll(sock, what, slice(left))? {
            return Ok(true);
        }
        if left.is_some_and(|l| l.is_zero()) || stop() {
            return Ok(false);
        }
    }
}

/// Wait until there is room to write something. False: not in this time, or `stop`.
pub fn writable<S: Pollable>(sock: &S, timeout: Duration, stop: &dyn Fn() -> bool) -> io::Result<bool> {
    wait(sock, For::Writing, Some(timeout), stop)
}

/// Wait for either of the two. False: neither in this time, or `stop`.
pub fn ready<S: Pollable>(sock: &S, timeout: Duration, stop: &dyn Fn() -> bool) -> io::Result<bool> {
    wait(sock, For::Both, Some(timeout), stop)
}

/// Connect within `timeout`. The buffers are in place before, as the window's scale is settled then.
pub fn connect(to: SocketAddr, timeout: Duration, stop: &Stop) -> io::Result<TcpStream> {
    let sock = Socket::new(Domain::for_address(to), Type::STREAM, None)?;
    tune(&sock);
    sock.set_nonblocking(true)?;
    let end = Instant::now() + timeout;
    match sock.connect(&to.into()) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::WouldBlock || in_progress(&e) => loop {
            if stop.is_set() {
                return Err(cancelled());
            }
            let left = end.saturating_duration_since(Instant::now());
            if poll(&sock, For::Writing, Some(left.min(Duration::from_millis(200))))? {
                if let Some(e) = sock.take_error()? {
                    return Err(e);
                }
                break;
            }
            if left.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
            }
        },
        Err(e) => return Err(e),
    }
    sock.set_nonblocking(false)?;
    let sock = TcpStream::from(sock);
    stop.watch(&sock)?;
    Ok(sock)
}

/// For a listener (what it accepts inherits all of it) or before a connect.
///
/// The receive buffer is fixed on purpose. Left alone, the system opens the window by what arrived in the
/// last round trip, which on a link that delivers in bursts stays near 200 KB: three quarters of a transfer
/// went by waiting for the window. Where a big buffer is not allowed the system's way is still better than
/// the small one we would get.
pub fn tune(sock: &Socket) {
    system::tune(sock);
    let _ = sock.set_tcp_nodelay(true);
    // Notice a peer that walked away while the connection is idle
    let alive = socket2::TcpKeepalive::new().with_time(Duration::from_secs(30)).with_interval(Duration::from_secs(10)).with_retries(6);
    let _ = sock.set_tcp_keepalive(&alive);
}

/// A big fixed buffer. False if we may not have one.
pub fn grow_buffer<'a>(sock: impl Into<SockRef<'a>>, receive: bool, size: usize) -> bool {
    system::grow_buffer(&sock.into(), receive, size)
}

fn in_progress(e: &io::Error) -> bool {
    e.raw_os_error() == Some(system::IN_PROGRESS)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum For {
    Reading,
    Writing,
    Both,
}

fn poll<S: Pollable>(sock: &S, what: For, timeout: Option<Duration>) -> io::Result<bool> {
    // Rounded up: a wait of 0.3 ms must not become a busy loop
    let ms = timeout.map_or(-1, |t| t.as_micros().div_ceil(1000).min(i32::MAX as u128) as i32);
    system::poll(sock.raw(), what != For::Writing, what != For::Reading, ms)
}

/// Something a system call can wait for
pub trait Pollable {
    fn raw(&self) -> system::Raw;
}

#[cfg(unix)]
impl<T: std::os::fd::AsRawFd> Pollable for T {
    fn raw(&self) -> system::Raw {
        self.as_raw_fd()
    }
}

#[cfg(windows)]
impl<T: std::os::windows::io::AsRawSocket> Pollable for T {
    fn raw(&self) -> system::Raw {
        self.as_raw_socket() as system::Raw
    }
}

#[cfg(unix)]
mod system {
    use super::*;
    use libc::{c_int, c_void, socklen_t};
    use std::os::fd::{AsRawFd, RawFd};

    pub type Raw = RawFd;
    pub const IN_PROGRESS: i32 = libc::EINPROGRESS;
    /// linux/tcp.h, kernel 6.15; not in the libc crate
    const TCP_RTO_MAX_MS: c_int = 44;
    /// TCP answers each lost retransmission by doubling its timer: after an 18 s gap it can sit idle for
    /// another half minute with the link long back.
    const RTO_MAX_MS: c_int = 1300;

    pub fn poll(sock: Raw, read: bool, write: bool, ms: i32) -> io::Result<bool> {
        let mut p = libc::pollfd { fd: sock, events: if read { libc::POLLIN } else { 0 } | if write { libc::POLLOUT } else { 0 }, revents: 0 };
        // SAFETY: one pollfd, which lives until the call returns
        match unsafe { libc::poll(&mut p, 1, ms) } {
            0 => Ok(false),
            n if n > 0 => Ok(true),
            _ => match io::Error::last_os_error() {
                e if e.kind() == io::ErrorKind::Interrupted => Ok(false),
                e => Err(e),
            },
        }
    }

    fn opt(sock: Raw, level: c_int, name: c_int, val: c_int) -> bool {
        // SAFETY: the option is an int, and its size is given with it
        unsafe { libc::setsockopt(sock, level, name, (&raw const val).cast::<c_void>(), size_of::<c_int>() as socklen_t) == 0 }
    }

    pub fn grow_buffer(sock: &Socket, receive: bool, size: usize) -> bool {
        let (force, plain, limit) = if receive {
            (libc::SO_RCVBUFFORCE, libc::SO_RCVBUF, "/proc/sys/net/core/rmem_max")
        } else {
            (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF, "/proc/sys/net/core/wmem_max")
        };
        let fd = sock.as_raw_fd();
        opt(fd, libc::SOL_SOCKET, force, size as c_int) || {
            let allowed: usize = std::fs::read_to_string(limit).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0);
            allowed >= size / 4 && opt(fd, libc::SOL_SOCKET, plain, size as c_int)
        }
    }

    pub fn tune(sock: &Socket) {
        let fd = sock.as_raw_fd();
        let tcp = |name, val| opt(fd, libc::IPPROTO_TCP, name, val);
        grow_buffer(sock, true, BUFFER);
        if grow_buffer(sock, false, BUFFER) {
            tcp(libc::TCP_NOTSENT_LOWAT, UNSENT as c_int);
        }
        // Keep knocking at least every 1.3 s, and give up by the clock. Capped retries use up the kernel's
        // retry count in 20 s, so the cap is only good together with the other two.
        if tcp(libc::TCP_USER_TIMEOUT, DEAD_PEER.as_millis() as c_int) && tcp(TCP_RTO_MAX_MS, RTO_MAX_MS) {
            tcp(libc::TCP_SYNCNT, 120);
        }
    }
}

#[cfg(windows)]
mod system {
    use super::*;
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IPPROTO_TCP, POLLRDNORM, POLLWRNORM, SOCKET, TCP_MAXRT, WSAEWOULDBLOCK, WSAPOLLFD, WSAPoll, setsockopt,
    };

    pub type Raw = SOCKET;
    pub const IN_PROGRESS: i32 = WSAEWOULDBLOCK;

    pub fn poll(sock: Raw, read: bool, write: bool, ms: i32) -> io::Result<bool> {
        let mut p = WSAPOLLFD { fd: sock, events: if read { POLLRDNORM } else { 0 } | if write { POLLWRNORM } else { 0 }, revents: 0 };
        // SAFETY: one WSAPOLLFD, which lives until the call returns
        match unsafe { WSAPoll(&mut p, 1, ms) } {
            0 => Ok(false),
            n if n > 0 => Ok(true),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn grow_buffer(sock: &Socket, receive: bool, size: usize) -> bool {
        if receive { sock.set_recv_buffer_size(size) } else { sock.set_send_buffer_size(size) }.is_ok()
    }

    pub fn tune(sock: &Socket) {
        grow_buffer(sock, true, BUFFER);
        // There is no limit for unsent bytes alone here: the buffer is that limit
        grow_buffer(sock, false, 2 * UNSENT);
        let seconds = DEAD_PEER.as_secs() as u32;
        // SAFETY: the option is a DWORD, and its size is given with it
        unsafe { setsockopt(sock.as_raw_socket() as SOCKET, IPPROTO_TCP, TCP_MAXRT, (&raw const seconds).cast(), 4) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Arc;

    #[test]
    fn stopping_wakes_a_reader() {
        let l = TcpListener::bind("[::1]:0").unwrap();
        let stop = Arc::new(Stop::default());
        let sock = connect(l.local_addr().unwrap(), Duration::from_secs(5), &stop).unwrap();
        let _peer = l.accept().unwrap();
        assert!(!readable(&sock, Some(Duration::from_millis(20)), &|| false).unwrap());
        let other = stop.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            other.now();
        });
        let began = Instant::now();
        let _ = readable(&sock, Some(Duration::from_secs(20)), &|| stop.is_set());
        assert!(began.elapsed() < Duration::from_secs(5));
        t.join().unwrap();
        assert_eq!(connect(l.local_addr().unwrap(), Duration::from_secs(5), &stop).unwrap_err().to_string(), "cancelled");
    }

    #[test]
    fn nobody_there() {
        let free = TcpListener::bind("[::1]:0").unwrap().local_addr().unwrap();
        assert_eq!(connect(free, Duration::from_secs(5), &Stop::default()).unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    }
}
