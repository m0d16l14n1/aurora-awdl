// SPDX-License-Identifier: GPL-2.0-only
//! The named pipe. Whoever is signed in at this computer may use it, but not over the network, and nobody but
//! us can offer it: programs trust it with the names of files.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    PeekNamedPipe,
};
use windows_sys::Win32::System::Power::{ES_CONTINUOUS, ES_SYSTEM_REQUIRED, SetThreadExecutionState};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};

use crate::archive::Bundle;
use crate::user::{Access, Token, User};
use crate::util::wide;
use crate::{Error, Result};

pub const NAME: &str = r"\\.\pipe\org.aurora.Awdl1";
/// Reading and writing, but not FILE_CREATE_PIPE_INSTANCE: that would be to answer in our place
const USE: &str = "0x12019b";
const ROOM: u32 = 64 << 10;

pub struct Listener {
    name: Vec<u16>,
    access: Access,
    /// Waits for the next program. There is always one, or the name would be free for a moment.
    next: Stream,
}

impl Listener {
    pub fn new(name: &str) -> Result<Listener> {
        let (name, access) = (wide(name), Access::new(&format!("(A;;{USE};;;IU)(A;;FA;;;SY)(A;;FA;;;BA)"))?);
        let next = instance(&name, &access, FILE_FLAG_FIRST_PIPE_INSTANCE).map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied => Error::bad("The AWDL service is running already"),
            _ => e.into(),
        })?;
        Ok(Listener { name, access, next })
    }

    pub fn accept(&mut self) -> io::Result<Stream> {
        // SAFETY: the OVERLAPPED stays where it is until the call is over
        let connected = self.next.wait(None, |pipe, over| unsafe { ConnectNamedPipe(pipe, over) });
        match connected {
            Err(e) if ![ERROR_PIPE_CONNECTED, ERROR_NO_DATA].map(|c| c as i32).contains(&e.raw_os_error().unwrap_or(0)) => return Err(e),
            _ => {} // it was quicker than we were, or is gone already
        }
        let next = instance(&self.name, &self.access, 0)?;
        Ok(std::mem::replace(&mut self.next, next))
    }
}

fn instance(name: &[u16], access: &Access, flags: u32) -> io::Result<Stream> {
    let mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    // SAFETY: the name ends with a zero, and the attributes last until after the call
    unsafe {
        let pipe = CreateNamedPipeW(name.as_ptr(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | flags, mode, PIPE_UNLIMITED_INSTANCES, ROOM, ROOM,
                                    0, &access.attributes());
        if pipe == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) } else { Ok(Stream(OwnedHandle::from_raw_handle(pipe))) }
    }
}

pub struct Stream(OwnedHandle);

impl AsRawHandle for Stream {
    fn as_raw_handle(&self) -> RawHandle {
        self.0.as_raw_handle()
    }
}

impl Stream {
    /// Start something and wait for its end. How many bytes it was.
    fn wait(&self, patience: Option<Duration>, start: impl FnOnce(RawHandle, *mut OVERLAPPED) -> i32) -> io::Result<usize> {
        let ms = patience.map_or(INFINITE, |p| p.as_millis().min(1 << 30) as u32);
        let pipe = self.as_raw_handle();
        // SAFETY: nothing uses `over` or the event any more when GetOverlappedResult has returned
        unsafe {
            let event = CreateEventW(null(), 1, 0, null());
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            let event = OwnedHandle::from_raw_handle(event);
            let mut over = OVERLAPPED { hEvent: event.as_raw_handle(), ..Default::default() };
            if start(pipe, &mut over) == 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                    return Err(e);
                }
            }
            if WaitForSingleObject(over.hEvent, ms) != WAIT_OBJECT_0 {
                CancelIoEx(pipe, &over);
            }
            let mut n = 0;
            if GetOverlappedResult(pipe, &over, &mut n, 1) != 0 {
                return Ok(n as usize);
            }
            let e = io::Error::last_os_error();
            Err(if e.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) { io::ErrorKind::TimedOut.into() } else { e })
        }
    }

    /// 0 when the other end is gone
    pub fn read(&self, room: &mut [u8], patience: Option<Duration>) -> io::Result<usize> {
        let (at, len) = (room.as_mut_ptr(), room.len() as u32);
        // SAFETY: the pointer and the length describe `room`, and `wait` returns when nobody writes to it any more
        match self.wait(patience, |pipe, over| unsafe { ReadFile(pipe, at, len, null_mut(), over) }) {
            Err(e) if e.raw_os_error().is_some_and(|c| [ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED].contains(&(c as u32))) => Ok(0),
            done => done,
        }
    }

    pub fn write_all(&self, mut data: &[u8], patience: Duration) -> io::Result<()> {
        while !data.is_empty() {
            let part = &data[..data.len().min(ROOM as usize)];
            // SAFETY: the pointer and the length describe `part`, and `wait` returns when nobody reads it any more
            let n = self.wait(Some(patience), |pipe, over| unsafe { WriteFile(pipe, part.as_ptr(), part.len() as u32, null_mut(), over) })?;
            data = &data[n..];
        }
        Ok(())
    }

    pub fn is_open(&self) -> bool {
        // SAFETY: asks only whether there is something, and takes nothing
        unsafe { PeekNamedPipe(self.as_raw_handle(), null_mut(), 0, null_mut(), null_mut(), null_mut()) != 0 }
    }

    pub fn client(&self) -> Result<Client> {
        let token = Token::of_client(self)?;
        Ok(Client { user: token.user()?, token })
    }
}

/// Whoever is at the other end
pub struct Client {
    token: Token,
    user: Option<User>,
}

impl Client {
    pub fn user(&self) -> Option<&User> {
        self.user.as_ref()
    }

    /// Opened as that user: we may read everything, and nobody is to send what only we may read.
    pub fn open(&self, paths: &[PathBuf]) -> Result<Bundle> {
        self.token.act(|| Bundle::opened(paths))?
    }
}

/// The computer does not fall asleep by itself until this is dropped, on the thread that made it.
pub struct Awake;

pub fn stay_awake() -> Option<Awake> {
    // SAFETY: a plain system call
    (unsafe { SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) } != 0).then_some(Awake)
}

impl Drop for Awake {
    fn drop(&mut self) {
        // SAFETY: a plain system call
        unsafe { SetThreadExecutionState(ES_CONTINUOUS) };
    }
}
