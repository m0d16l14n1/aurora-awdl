// SPDX-License-Identifier: GPL-2.0-only
//! A Unix socket, only to try the pipe's side of things: on Linux the service is on D-Bus.

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::Duration;

use crate::Result;
use crate::archive::Bundle;
use crate::user::User;

pub const NAME: &str = "/run/aurora-awdl.sock";

pub struct Listener(UnixListener);

impl Listener {
    pub fn new(name: &str) -> io::Result<Listener> {
        UnixListener::bind(name).map(Listener)
    }

    pub fn accept(&mut self) -> io::Result<Stream> {
        self.0.accept().map(|(stream, _)| Stream(stream))
    }
}

pub struct Stream(UnixStream);

impl Stream {
    /// 0 when the other end is gone
    pub fn read(&self, room: &mut [u8], patience: Option<Duration>) -> io::Result<usize> {
        self.0.set_read_timeout(patience)?;
        (&self.0).read(room)
    }

    pub fn write_all(&self, data: &[u8], patience: Duration) -> io::Result<()> {
        self.0.set_write_timeout(Some(patience))?;
        (&self.0).write_all(data)
    }

    pub fn is_open(&self) -> bool {
        let mut room = [0u8; 1];
        // SAFETY: the pointer and the length describe `room`
        let n = unsafe { libc::recv(self.0.as_raw_fd(), room.as_mut_ptr().cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
        n > 0 || n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock
    }

    pub fn client(&self) -> Result<Client> {
        // SAFETY: getuid cannot fail
        Ok(Client(User::new(unsafe { libc::getuid() })))
    }
}

/// Always the one who runs this
pub struct Client(Option<User>);

impl Client {
    pub fn user(&self) -> Option<&User> {
        self.0.as_ref()
    }

    pub fn open(&self, paths: &[PathBuf]) -> Result<Bundle> {
        Bundle::opened(paths)
    }
}

pub fn stay_awake() -> Option<()> {
    None
}
