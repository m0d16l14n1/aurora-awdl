// SPDX-License-Identifier: GPL-2.0-only
//! Handing files over to aurora-awdld on Linux.
//!
//! The service runs as root and never gets paths to open: we open the files as the user and pass
//! the descriptors over a socket pair, a packet each. service/src/outbox.rs is the other side and
//! says what the packets look like: "D<path>" a folder, "F<path>" and a descriptor, "E" the end.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;

pub struct Handover(JoinHandle<Option<String>>);

impl Handover {
    /// Starts handing them over, to the returned end of the pair
    pub fn start(paths: Vec<PathBuf>) -> io::Result<(Handover, OwnedFd)> {
        let mut fds = [0; 2];
        // SAFETY: socketpair fills in two descriptors that nobody else owns
        let (ours, theirs) = unsafe {
            if libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
        };
        let work = std::thread::Builder::new().name("awdl-files".into()).spawn(move || match offer(&ours, &paths) {
            // The service gave up on them: its answer says why
            Err(Failed(_, e)) if matches!(e.raw_os_error(), Some(libc::EPIPE | libc::ECONNRESET)) => None,
            Err(Failed(name, e)) => Some(format!("Can’t send {name}: {}", reason(&e))),
            Ok(()) => None,
        })?;
        Ok((Handover(work), theirs))
    }

    /// After the service said no: was it because of a file that we could not open?
    pub fn problem(self) -> Option<String> {
        self.0.join().ok().flatten()
    }
}

struct Failed(String, io::Error);

fn reason(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::NotFound => "it is no longer there".into(),
        io::ErrorKind::PermissionDenied => "you may not read it".into(),
        _ => e.to_string().split(" (os error").next().unwrap_or("").to_lowercase(),
    }
}

fn offer(sock: &OwnedFd, paths: &[PathBuf]) -> Result<(), Failed> {
    for (path, name) in paths.iter().zip(share_names(paths)) {
        if path.is_dir() {
            offer_folder(sock, path, name.as_bytes())?;
        } else {
            offer_file(sock, path, name.as_bytes())?;
        }
    }
    send(sock, b'E', b"", None).map_err(|e| Failed("them".into(), e))
}

fn offer_folder(sock: &OwnedFd, path: &Path, name: &[u8]) -> Result<(), Failed> {
    let fail = |e| Failed(shown(path), e);
    send(sock, b'D', name, None).map_err(fail)?;
    let mut inside = std::fs::read_dir(path).and_then(|d| d.collect::<io::Result<Vec<_>>>()).map_err(fail)?;
    inside.sort_by_key(|e| e.file_name());
    for entry in inside {
        let kind = entry.file_type().map_err(fail)?; // of a link itself: links are left out, as in any upload
        let sub = [name, b"/", entry.file_name().as_bytes()].concat();
        if kind.is_dir() {
            offer_folder(sock, &entry.path(), &sub)?;
        } else if kind.is_file() {
            offer_file(sock, &entry.path(), &sub)?;
        }
    }
    Ok(())
}

fn offer_file(sock: &OwnedFd, path: &Path, name: &[u8]) -> Result<(), Failed> {
    // O_NONBLOCK: opening a named pipe would hang here; the service turns it down
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC).open(path);
    file.and_then(|f| send(sock, b'F', name, Some(f.as_raw_fd()))).map_err(|e| Failed(shown(path), e))
}

fn shown(path: &Path) -> String {
    crate::text::plain(&path.file_name().unwrap_or(OsStr::new("a file")).to_string_lossy())
}

fn send(sock: &OwnedFd, kind: u8, name: &[u8], fd: Option<i32>) -> io::Result<()> {
    if name.len() > 4096 {
        return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
    }
    let packet = [&[kind], name].concat();
    // SAFETY: everything sendmsg reads lives in this frame, and `room` holds one descriptor
    unsafe {
        let mut iov = libc::iovec { iov_base: packet.as_ptr() as *mut _, iov_len: packet.len() };
        let mut room = [0u64; 4];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if let Some(fd) = fd {
            msg.msg_control = room.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(4) as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(4) as _;
            libc::CMSG_DATA(c).cast::<i32>().write_unaligned(fd);
        }
        loop {
            if libc::sendmsg(sock.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) >= 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}

/// Two files with the same name from different folders: "a.txt", "a 2.txt", as the service does it
fn share_names(paths: &[PathBuf]) -> Vec<OsString> {
    let mut taken = HashSet::new();
    paths.iter().map(|p| {
        let base = p.file_name().unwrap_or(OsStr::new("file")).to_os_string();
        let mut name = base.clone();
        let mut i = 1;
        while !taken.insert(name.to_ascii_lowercase()) {
            i += 1;
            let mut next = Path::new(&base).file_stem().unwrap_or(&base).to_os_string();
            next.push(format!(" {i}"));
            if let Some(end) = Path::new(&base).extension() {
                next.push(".");
                next.push(end);
            }
            name = next;
        }
        name
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let p: Vec<PathBuf> = ["/a/x.txt", "/b/x.txt", "/c/X.txt", "/d/y"].iter().map(PathBuf::from).collect();
        assert_eq!(share_names(&p), ["x.txt", "x 2.txt", "X 3.txt", "y"]);
    }

    #[test]
    fn a_file_that_is_gone() {
        let (h, theirs) = Handover::start(vec!["/nonexistent/x.jpg".into()]).unwrap();
        assert_eq!(h.problem().unwrap(), "Can’t send x.jpg: it is no longer there");
        drop(theirs);
        // The service closed its end first: not our problem
        let (h, theirs) = Handover::start(vec!["/etc/hostname".into(); 2000]).unwrap();
        drop(theirs);
        assert_eq!(h.problem(), None);
    }
}
