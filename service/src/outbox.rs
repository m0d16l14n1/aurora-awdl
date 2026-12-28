// SPDX-License-Identifier: GPL-2.0-only
//! How files come from a desktop program for sending.
//!
//! We run as root, so nobody gives us paths to open: the program opens the files as its user and hands over the
//! descriptors. One message on the bus carries few of them, so they come over a socket pair whose other end
//! the program keeps, a packet each. A packet is a kind, a path in what is sent, and for a file its descriptor:
//!
//! - `D<path>`: a folder, before anything in it
//! - `F<path>`: a file, with one descriptor
//! - `E`: the end. Without it the program went away halfway, and nothing is sent.
//!
//! They are read through those descriptors when their turn comes. Nothing is copied.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use crate::archive::Bundle;
use crate::{Error, Result};

const MAX_ENTRIES: usize = 50_000;
/// How long the program may say nothing
const PATIENCE: Duration = Duration::from_secs(60);

/// Take everything the program sends until its end mark.
pub fn receive(channel: &OwnedFd) -> Result<Bundle> {
    let mut files = Bundle::default();
    let mut room = [0; 4096 + 64];
    for _ in 0..MAX_ENTRIES {
        let (packet, file) = next(channel, &mut room)?;
        let Some((kind, name)) = packet.split_first() else {
            return Err(Error::bad("The program that is sending went away"));
        };
        let name = String::from_utf8_lossy(name);
        let name = name.split('/').map(clean_part).collect::<Vec<_>>().join("/");
        match (*kind, file) {
            (b'E', _) if files.is_empty() => return Err(Error::bad("There is nothing to send")),
            (b'E', _) => return Ok(files),
            (b'D', _) => files.add_folder(&name),
            (b'F', Some(file)) => files.add_file(&name, file)?,
            _ => return Err(Error::bad("That is neither a file nor a folder")),
        }
    }
    Err(Error::bad(format!("More than {MAX_ENTRIES} files at once are too many")))
}

/// One part of a path: never empty, "." or "..", and nothing that leads elsewhere
pub fn clean_part(name: &str) -> String {
    let name: String = name.chars().filter(|c| !matches!(c, '/' | '\0')).collect();
    let name = name.trim();
    if matches!(name, "" | "." | "..") { "file".into() } else { name.into() }
}

/// Empty at the end
fn next<'a>(channel: &OwnedFd, room: &'a mut [u8]) -> Result<(&'a [u8], Option<File>)> {
    if !crate::fds::wait(&[channel], Some(PATIENCE)) {
        return Err(Error::bad("The program that is sending has stopped"));
    }
    let mut iov = libc::iovec { iov_base: room.as_mut_ptr().cast(), iov_len: room.len() };
    let mut control = [0u64; 4];
    // SAFETY: all recvmsg writes to lives in this frame, and `control` holds one descriptor, which is ours then
    let (n, flags, file) = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        (msg.msg_iov, msg.msg_iovlen) = (&mut iov, 1);
        // CMSG_SPACE would have room for a second one, which nobody would close
        (msg.msg_control, msg.msg_controllen) = (control.as_mut_ptr().cast(), libc::CMSG_LEN(4) as _);
        let n = loop {
            let n = libc::recvmsg(channel.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT);
            if n >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break n;
            }
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            return Err(if e.kind() == io::ErrorKind::ConnectionReset { Error::bad("The program that is sending went away") } else { e.into() });
        }
        let c = libc::CMSG_FIRSTHDR(&msg);
        let has = !c.is_null() && ((*c).cmsg_level, (*c).cmsg_type) == (libc::SOL_SOCKET, libc::SCM_RIGHTS) && (*c).cmsg_len as usize >= libc::CMSG_LEN(4) as usize;
        let file = has.then(|| File::from_raw_fd(libc::CMSG_DATA(c).cast::<i32>().read_unaligned()));
        (n as usize, msg.msg_flags, file)
    };
    if flags & libc::MSG_TRUNC != 0 {
        return Err(Error::bad("A file name is too long"));
    }
    if flags & libc::MSG_CTRUNC != 0 {
        return Err(Error::bad("There are too many open files"));
    }
    Ok((&room[..n], file))
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;
    use crate::archive::Frames;
    use crate::util::TempDir;

    struct Program(Option<OwnedFd>);

    impl Program {
        fn new() -> (Program, OwnedFd) {
            let mut fds = [0; 2];
            // SAFETY: socketpair fills in two descriptors that nobody else owns
            let (ours, theirs) = unsafe {
                assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()), 0);
                (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
            };
            (Program(Some(ours)), theirs)
        }

        fn send(&self, packet: &[u8], files: &[&File]) -> &Self {
            let mut iov = libc::iovec { iov_base: packet.as_ptr() as *mut _, iov_len: packet.len() };
            let mut control = [0u64; 8];
            // SAFETY: everything sendmsg reads lives in this frame, and `control` holds as many descriptors as we send
            unsafe {
                let mut msg: libc::msghdr = std::mem::zeroed();
                (msg.msg_iov, msg.msg_iovlen) = (&mut iov, 1);
                if !files.is_empty() {
                    let size = 4 * files.len() as u32;
                    (msg.msg_control, msg.msg_controllen) = (control.as_mut_ptr().cast(), libc::CMSG_SPACE(size) as _);
                    let c = libc::CMSG_FIRSTHDR(&msg);
                    ((*c).cmsg_level, (*c).cmsg_type, (*c).cmsg_len) = (libc::SOL_SOCKET, libc::SCM_RIGHTS, libc::CMSG_LEN(size) as _);
                    for (i, file) in files.iter().enumerate() {
                        libc::CMSG_DATA(c).cast::<i32>().add(i).write_unaligned(file.as_raw_fd());
                    }
                }
                assert_eq!(libc::sendmsg(self.0.as_ref().unwrap().as_raw_fd(), &msg, 0), packet.len() as isize);
            }
            self
        }
    }

    fn why(result: Result<Bundle>) -> String {
        result.err().unwrap().to_string()
    }

    #[test]
    fn files_and_folders() {
        let dir = TempDir::new();
        let path = dir.path().join("x");
        std::fs::write(&path, "in it").unwrap();
        let mut file = File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        file.read_to_end(&mut Vec::new()).unwrap(); // where the program stopped reading does not matter

        let (program, ours) = Program::new();
        program.send(b"DTrip", &[]).send("DTrip/день 1".as_bytes(), &[]).send("FTrip/день 1/a.txt".as_bytes(), &[&file]);
        program.send(b"F../../etc/../b.jpg", &[&file]).send(b"E", &[]);
        let files = receive(&ours).unwrap();
        assert_eq!(files.names(), ["Trip"]);
        assert_eq!(files.total(), 10);
        for _ in 0..2 {
            let mut frames = Frames::new(&files);
            let mut all = Vec::new();
            while let Some((frame, _)) = frames.next_frame().unwrap() {
                all.extend_from_slice(frame);
            }
            assert!(!all.is_empty());
        }
    }

    #[test]
    fn what_is_wrong() {
        let (program, ours) = Program::new();
        program.send(b"Dhalf", &[]);
        drop(program);
        assert!(why(receive(&ours)).contains("went away"));

        let null = File::open("/dev/null").unwrap();
        for (packets, files, text) in [
            (vec![b"E".to_vec()], vec![], "nothing to send"),
            (vec![b"Fx".to_vec()], vec![], "neither a file"),
            (vec![b"Xx".to_vec()], vec![], "neither a file"),
            (vec![b"Fx".to_vec()], vec![&null], "not a regular file"),
            (vec![b"Fx".to_vec()], vec![&null, &null, &null], "too many open files"),
            (vec![[b"D".as_slice(), &[b'x'; 5000]].concat()], vec![], "name is too long"),
        ] {
            let (program, ours) = Program::new();
            for packet in &packets {
                program.send(packet, &files);
            }
            let said = why(receive(&ours));
            assert!(said.contains(text), "{said}");
        }
    }

    #[test]
    fn parts() {
        for (name, want) in [("a b.txt", "a b.txt"), ("", "file"), (" .. ", "file"), (".", "file"), ("a\0b/", "ab")] {
            assert_eq!(clean_part(name), want);
        }
    }
}
