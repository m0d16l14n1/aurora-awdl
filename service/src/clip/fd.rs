// SPDX-License-Identifier: GPL-2.0-only
//! Descriptors that go through a Unix socket, beside the bytes

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

/// libwayland sends up to 28 at once
const MOST: usize = 28;
const ROOM: usize = MOST * size_of::<RawFd>() + size_of::<libc::cmsghdr>() + 16;

/// Aligned as the kernel's headers have to be
#[repr(align(8))]
struct Control([u8; ROOM]);

fn retry(mut call: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        match call() {
            n if n >= 0 => return Ok(n as usize),
            _ => match io::Error::last_os_error() {
                e if e.kind() == io::ErrorKind::Interrupted => {}
                e => return Err(e),
            },
        }
    }
}

/// All of the bytes, the descriptor with the first of them
pub fn send(sock: &UnixStream, mut data: &[u8], mut fd: Option<BorrowedFd>) -> io::Result<()> {
    while !data.is_empty() {
        let mut control = Control([0; ROOM]);
        let mut piece = libc::iovec { iov_base: data.as_ptr().cast_mut().cast(), iov_len: data.len() };
        // SAFETY: all pointers in the message lead to things that live until the call returns, with their
        // sizes. The first header fits into the buffer, and so does one descriptor after it.
        let n = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            (msg.msg_iov, msg.msg_iovlen) = (&mut piece, 1);
            if let Some(fd) = &fd {
                msg.msg_control = control.0.as_mut_ptr().cast();
                msg.msg_controllen = libc::CMSG_SPACE(size_of::<RawFd>() as u32) as _;
                let head = libc::CMSG_FIRSTHDR(&msg);
                (*head).cmsg_level = libc::SOL_SOCKET;
                (*head).cmsg_type = libc::SCM_RIGHTS;
                (*head).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
                libc::CMSG_DATA(head).cast::<RawFd>().write_unaligned(fd.as_raw_fd());
            }
            retry(|| libc::sendmsg(sock.as_raw_fd(), &msg, libc::MSG_NOSIGNAL))?
        };
        fd = None;
        data = &data[n..];
    }
    Ok(())
}

/// What comes next: so many bytes (0 at the end), and the descriptors that came with them
pub fn receive(sock: &UnixStream, buf: &mut [u8], fds: &mut VecDeque<OwnedFd>) -> io::Result<usize> {
    let mut control = Control([0; ROOM]);
    let mut piece = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    // SAFETY: as above; the kernel says how much of the control buffer it filled, and each descriptor in it
    // is a new one, which is ours.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        (msg.msg_iov, msg.msg_iovlen) = (&mut piece, 1);
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = ROOM as _;
        let n = retry(|| libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC))?;
        let mut head = libc::CMSG_FIRSTHDR(&msg);
        while !head.is_null() {
            if (*head).cmsg_level == libc::SOL_SOCKET && (*head).cmsg_type == libc::SCM_RIGHTS {
                let size = (*head).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                for i in 0..size / size_of::<RawFd>() {
                    fds.push_back(OwnedFd::from_raw_fd(libc::CMSG_DATA(head).cast::<RawFd>().add(i).read_unaligned()));
                }
            }
            head = libc::CMSG_NXTHDR(&msg, head);
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "descriptors were lost"));
        }
        Ok(n)
    }
}

pub fn nonblocking(file: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: plain system calls on a descriptor that is open
    unsafe {
        let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsFd;

    #[test]
    fn a_pipe_through_a_socket() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut out, into) = io::pipe().unwrap();
        send(&a, b"abc", Some(into.as_fd())).unwrap();
        send(&a, b"def", None).unwrap();
        drop((into, a));
        let (mut buf, mut fds, mut text) = ([0; 64], VecDeque::new(), Vec::new());
        loop {
            match receive(&b, &mut buf, &mut fds).unwrap() {
                0 => break,
                n => text.extend_from_slice(&buf[..n]),
            }
        }
        assert_eq!((&text[..], fds.len()), (&b"abcdef"[..], 1));
        std::fs::File::from(fds.pop_front().unwrap()).write_all(b"through").unwrap();
        let mut got = String::new();
        out.read_to_string(&mut got).unwrap();
        assert_eq!(got, "through");
    }
}
