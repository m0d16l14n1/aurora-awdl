// SPDX-License-Identifier: GPL-2.0-only
//! Waiting for descriptors on Linux, and telling the kernel what not to wake us up for.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

/// Waits until one of these can be read. False after `time`.
pub fn wait(fds: &[&OwnedFd], time: Option<Duration>) -> bool {
    let mut set: Vec<libc::pollfd> =
        fds.iter().map(|fd| libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 }).collect();
    let ms = time.map_or(-1, |t| t.as_millis().min(60_000) as i32 + 1);
    // SAFETY: the pointer and the length describe `set`
    unsafe { libc::poll(set.as_mut_ptr(), set.len() as libc::nfds_t, ms) > 0 }
}

/// Wakes up a thread that waits for descriptors, for good
pub struct Alarm(OwnedFd);

impl Alarm {
    pub fn new() -> io::Result<Alarm> {
        // SAFETY: a plain system call; the descriptor is ours from here on
        match unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) } {
            -1 => Err(io::Error::last_os_error()),
            fd => Ok(Alarm(unsafe { OwnedFd::from_raw_fd(fd) })),
        }
    }

    pub fn ring(&self) {
        // SAFETY: eight bytes, as an eventfd wants them
        unsafe { libc::write(self.0.as_raw_fd(), 1u64.to_ne_bytes().as_ptr().cast(), 8) };
    }

    pub fn fd(&self) -> &OwnedFd {
        &self.0
    }

    pub fn rang(&self) -> bool {
        wait(&[&self.0], Some(Duration::ZERO))
    }
}

/// Have the kernel drop what a socket has no use for. The program is classic BPF: code, two jumps, value.
pub fn filter(socket: &OwnedFd, program: &[(u16, u8, u8, u32)]) -> io::Result<()> {
    let mut code: Vec<libc::sock_filter> =
        program.iter().map(|&(code, jt, jf, k)| libc::sock_filter { code, jt, jf, k }).collect();
    let program = libc::sock_fprog { len: code.len() as u16, filter: code.as_mut_ptr() };
    // SAFETY: the program and its length describe `code`, which the kernel copies
    let rc = unsafe {
        libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, (&raw const program).cast(),
                         size_of_val(&program) as libc::socklen_t)
    };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// One packet, or nothing if there is none waiting (the socket does not block)
pub fn read<'a>(fd: &OwnedFd, buf: &'a mut [u8]) -> io::Result<Option<&'a [u8]>> {
    // SAFETY: the pointer and the length describe `buf`
    let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    if n >= 0 {
        return Ok(Some(&buf[..n as usize]));
    }
    match io::Error::last_os_error() {
        e if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => Ok(None),
        e => Err(e),
    }
}
