// SPDX-License-Identifier: GPL-2.0-only
//! A user is a SID here, and a thread does the moving while it has that user's rights: Windows lends them to
//! single threads. That needs the user to be signed in.

use std::ffi::OsString;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use serde_json::Value;
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetTokenInformation, ImpersonateLoggedOnUser, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    PSID, RevertToSelf, SECURITY_ATTRIBUTES, SetKernelObjectSecurity, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY, TOKEN_USER, TokenUser,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_WRITE_ATTRIBUTES,
    READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSEnumerateSessionsW, WTSFreeMemory, WTSQueryUserToken,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken};
use windows_sys::Win32::UI::Shell::{FOLDERID_Downloads, KF_FLAG_CREATE, SHGetKnownFolderPath};

use crate::archive::{disk_space, room_on};
use crate::mover::{self, Moved};
use crate::util::wide;
use crate::{Error, Result};

/// What browsers write beside a file, too: Windows then asks before it runs a program from another device
const FROM_ELSEWHERE: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";

/// The text form of a person's SID
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User(String);

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Memory that Windows made for us with LocalAlloc
struct Local(*mut core::ffi::c_void);

// SAFETY: plain memory, which any thread may read and give back
unsafe impl Send for Local {}

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: made by a call that says LocalFree is for it, and nobody has it after us
        unsafe { LocalFree(self.0) };
    }
}

impl User {
    /// None for the system itself and its services, which have no Downloads
    fn of(sid: PSID) -> Result<Option<User>> {
        let mut text = null_mut();
        // SAFETY: the callers give a SID; the text ends with a zero
        let text = unsafe {
            check(ConvertSidToStringSidW(sid, &mut text))?;
            let _free = Local(text.cast());
            string(text)
        };
        Ok(User::parse(&text))
    }

    pub(super) fn parse(text: &str) -> Option<User> {
        // Accounts of this computer or its domain, and those of the cloud. Nothing else gets into an SDDL text below.
        let person = ["S-1-5-21-", "S-1-12-1-"].iter().find_map(|start| text.strip_prefix(start))?;
        (person.len() < 100 && person.split('-').all(|n| n.parse::<u32>().is_ok())).then(|| User(text.into()))
    }

    pub fn to_json(&self) -> Value {
        self.0.clone().into()
    }

    pub(super) fn move_all(&self, from: &Path) -> Result<Moved> {
        let token = Token::signed_in(self)?;
        let access = Access::new(&format!("(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{})", self.0))?;
        give(from, &access)?;
        let downloads = token.downloads()?;
        token.act(|| mover::move_all(from, &downloads))
    }

    /// How many bytes may arrive in this folder of the service's so that they can be moved to the user's Downloads,
    /// too. None: as many as there is room for in here, since on the same disk nothing is copied.
    pub fn room(&self, from: &Path) -> Result<Option<u64>> {
        let disk = |path: &Path| Ok::<_, io::Error>(path.canonicalize()?.components().next().map(|c| c.as_os_str().to_owned()));
        let token = Token::signed_in(self)?;
        let (downloads, ours) = (token.downloads()?, disk(from)?);
        token.act(|| if disk(&downloads)? == ours { Ok(None) } else { Ok(Some(room_on(disk_space(&downloads)?, 1))) })?
    }
}

/// SAFETY: the pointer leads to UTF-16 that ends with a zero
unsafe fn os_string(text: *const u16) -> OsString {
    // SAFETY: as above
    unsafe {
        let len = (0..).take_while(|i| *text.add(*i) != 0).count();
        OsString::from_wide(std::slice::from_raw_parts(text, len))
    }
}

/// SAFETY: the pointer leads to UTF-16 that ends with a zero
unsafe fn string(text: *const u16) -> String {
    // SAFETY: as above
    unsafe { os_string(text) }.to_string_lossy().into_owned()
}

// ---------------------------------------------------------------- somebody's rights

pub struct Token(OwnedHandle);

/// Lent to this thread until it is dropped
struct Lent;

impl Drop for Lent {
    fn drop(&mut self) {
        // SAFETY: a plain system call
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort(); // this thread must not go on as somebody else
        }
    }
}

impl Token {
    /// Whoever is at the other end of a pipe. Something must have been read from it before.
    pub fn of_client(pipe: &impl AsRawHandle) -> Result<Token> {
        // SAFETY: the handle is a pipe's, and the thread has its own rights again after this
        unsafe {
            check(ImpersonateNamedPipeClient(pipe.as_raw_handle()))?;
            let _lent = Lent;
            let mut token = null_mut();
            check(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE, 1, &mut token))?;
            Ok(Token(OwnedHandle::from_raw_handle(token)))
        }
    }

    /// Only the system itself may ask for one of these.
    fn signed_in(user: &User) -> Result<Token> {
        let mut sessions: *mut WTS_SESSION_INFOW = null_mut();
        let mut n = 0;
        // SAFETY: Windows fills in a list of `n`, which is given back after it was read
        let ids: Vec<u32> = unsafe {
            check(WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut sessions, &mut n))?;
            let ids = std::slice::from_raw_parts(sessions, n as usize).iter().map(|s| s.SessionId).collect();
            WTSFreeMemory(sessions.cast());
            ids
        };
        for id in ids {
            let mut token = null_mut();
            // SAFETY: the pointer leads to a handle, which is ours if this works
            let token = unsafe {
                if WTSQueryUserToken(id, &mut token) == 0 {
                    continue; // nobody is signed in there
                }
                Token(OwnedHandle::from_raw_handle(token))
            };
            if token.user()?.as_ref() == Some(user) {
                return Ok(token);
            }
        }
        // To try all this without being the system
        let ours = Token::ours()?;
        if ours.user()?.as_ref() == Some(user) { Ok(ours) } else { Err(Error::bad("The user is not signed in any more")) }
    }

    /// Of this process
    pub fn ours() -> Result<Token> {
        let mut token = null_mut();
        // SAFETY: the pointer leads to a handle, which is ours if this works
        unsafe {
            check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE, &mut token))?;
            Ok(Token(OwnedHandle::from_raw_handle(token)))
        }
    }

    fn handle(&self) -> HANDLE {
        self.0.as_raw_handle()
    }

    pub fn user(&self) -> Result<Option<User>> {
        self.with_sid(User::of)
    }

    fn with_sid<T>(&self, read: impl FnOnce(PSID) -> Result<T>) -> Result<T> {
        let mut len = 0;
        // SAFETY: the second call gets as much room as the first asked for, aligned for the pointer in it
        unsafe {
            GetTokenInformation(self.handle(), TokenUser, null_mut(), 0, &mut len);
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
                return Err(e.into());
            }
            let mut room = vec![0u64; (len as usize).div_ceil(8)];
            check(GetTokenInformation(self.handle(), TokenUser, room.as_mut_ptr().cast(), len, &mut len))?;
            read((*room.as_ptr().cast::<TOKEN_USER>()).User.Sid)
        }
    }

    /// Do it with this user's rights. Everything has to happen on this thread.
    pub fn act<T>(&self, what: impl FnOnce() -> T) -> Result<T> {
        // SAFETY: the token has the rights this asks for; `Lent` ends it, also after a panic
        unsafe { check(ImpersonateLoggedOnUser(self.handle()))? };
        let _lent = Lent;
        Ok(what())
    }

    fn downloads(&self) -> Result<PathBuf> {
        let mut path = null_mut();
        // SAFETY: the path is to be given back in every case, and ends with a zero if there is one
        unsafe {
            let rc = SHGetKnownFolderPath(&FOLDERID_Downloads, KF_FLAG_CREATE as u32, self.handle(), &mut path);
            let found = (rc >= 0).then(|| os_string(path));
            CoTaskMemFree(path.cast());
            found.map(PathBuf::from).ok_or_else(|| Error::bad(format!("The user has no Downloads folder ({rc:#x})")))
        }
    }
}

// ---------------------------------------------------------------- who may use a file

/// A list of who may do what
pub struct Access(Local);

impl Access {
    /// The entries as in an SDDL text: `(A;;FA;;;SY)`
    pub fn new(entries: &str) -> Result<Access> {
        Access::parse(&format!("D:{entries}"))
    }

    fn parse(sddl: &str) -> Result<Access> {
        let mut list = null_mut();
        // SAFETY: the text ends with a zero, and what this makes is given back by `Local`
        check(unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl).as_ptr(), SDDL_REVISION_1, &mut list, null_mut()) })?;
        Ok(Access(Local(list)))
    }

    fn descriptor(&self) -> PSECURITY_DESCRIPTOR {
        self.0.0
    }

    /// For the call that makes something. It is good as long as `self`.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: self.descriptor(), bInheritHandle: 0 }
    }
}

/// A folder only the system and administrators get into. In ProgramData anybody may make folders, so one that
/// is there already has to be theirs.
pub fn private_dir(path: &Path) -> Result<()> {
    let access = Access::parse("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // SAFETY: the path ends with a zero, and the attributes last until after the call
    match check(unsafe { CreateDirectoryW(wide(path).as_ptr(), &access.attributes()) }) {
        Err(e) if e.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) => {}
        done => return Ok(done?),
    }
    let dir = OpenOptions::new().access_mode(READ_CONTROL | WRITE_DAC | FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    let st = dir.metadata()?;
    let link = std::os::windows::fs::MetadataExt::file_attributes(&st) & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    if !st.is_dir() || link || !trusted(&dir)? {
        return Err(Error::bad(format!("{} belongs to somebody else: delete it and start again", path.display())));
    }
    set_access(&dir, &access)
}

/// Is the owner the system, an administrator's program, or whoever runs this?
fn trusted(dir: &File) -> Result<bool> {
    let (mut owner, mut all) = (null_mut(), null_mut());
    // SAFETY: `owner` leads into `all`, which is given back after the last look at it
    unsafe {
        let rc = GetSecurityInfo(dir.as_raw_handle(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, null_mut(), null_mut(), null_mut(), &mut all);
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32).into());
        }
        let _free = Local(all);
        if IsWellKnownSid(owner, WinLocalSystemSid) != 0 || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0 {
            return Ok(true);
        }
        let owner = User::of(owner)?;
        Ok(owner.is_some() && owner == Token::ours()?.user()?)
    }
}

/// Of this one alone: the calls that also go through a folder follow what somebody may have put in there.
fn set_access(file: &File, access: &Access) -> Result<()> {
    // SAFETY: the handle has WRITE_DAC, and the descriptor lasts until after the call
    Ok(check(unsafe { SetKernelObjectSecurity(file.as_raw_handle(), DACL_SECURITY_INFORMATION, access.descriptor()) })?)
}

/// Everything in there first, the folder itself last: until then nobody but us gets in.
fn give(path: &Path, access: &Access) -> Result<()> {
    let st = fs::symlink_metadata(path)?;
    if st.is_dir() {
        for entry in fs::read_dir(path)? {
            give(&entry?.path(), access)?;
        }
    }
    let file = OpenOptions::new().access_mode(WRITE_DAC | FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    if st.is_file() {
        let mut beside = path.as_os_str().to_owned();
        beside.push(":Zone.Identifier");
        if let Err(e) = fs::write(beside, FROM_ELSEWHERE) {
            log::debug!("{}: {e}", path.display()); // a disk without such streams
        }
        file.set_times(FileTimes::new().set_modified(st.modified()?))?;
    }
    set_access(&file, access)
}

/// The text of a SID as Windows writes it, or None if it is no SID
#[cfg(test)]
fn canonical(text: &str) -> Option<String> {
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    let mut sid = null_mut();
    // SAFETY: the text ends with a zero, and what this makes is given back by `Local`
    unsafe {
        check(ConvertStringSidToSidW(wide(text).as_ptr(), &mut sid)).ok()?;
        let _free = Local(sid);
        let mut text = null_mut();
        check(ConvertSidToStringSidW(sid, &mut text)).ok()?;
        let _free = Local(text.cast());
        Some(string(text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TempDir;

    #[test]
    fn users() {
        let me = "S-1-5-21-1004336348-1177238915-682003330-1001";
        let user = User::parse(me).unwrap();
        assert_eq!(canonical(me).as_deref(), Some(me));
        assert_eq!(User::from_json(&user.to_json()), Some(user));
        for other in ["S-1-5-18", "S-1-5-21-", "S-1-5-21-1-x", "S-1-5-21-1)(A;;FA;;;WD", "1000", ""] {
            assert_eq!(User::parse(other), None, "{other}");
        }
        assert_eq!(User::from_json(&Value::Null), None);
    }

    #[test]
    fn rights_of_our_own() {
        let ours = Token::ours().unwrap();
        let user = ours.user().unwrap();
        assert_eq!(ours.act(|| 7).unwrap(), 7);
        if let Some(user) = user {
            assert_eq!(Token::signed_in(&user).unwrap().user().unwrap(), Some(user));
        }
        assert!(ours.downloads().unwrap().is_absolute());
    }

    #[test]
    fn a_folder_of_our_own() {
        let dir = TempDir::new();
        let path = dir.path().join("a/b");
        private_dir(&path).unwrap();
        private_dir(&path).unwrap(); // ours already
        fs::write(path.join("x"), "x").unwrap();
        fs::write(dir.path().join("file"), "x").unwrap();
        assert!(private_dir(&dir.path().join("file")).is_err());
    }

    #[test]
    fn given_away() {
        let dir = TempDir::new();
        let from = dir.path().join("t1");
        fs::create_dir_all(from.join("sub")).unwrap();
        fs::write(from.join("sub/x.exe"), "x").unwrap();
        let then = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        File::options().write(true).open(from.join("sub/x.exe")).unwrap().set_modified(then).unwrap();
        give(&from, &Access::new("(A;;FA;;;WD)").unwrap()).unwrap();
        assert_eq!(fs::read(from.join("sub/x.exe:Zone.Identifier")).unwrap(), FROM_ELSEWHERE);
        assert_eq!(fs::metadata(from.join("sub/x.exe")).unwrap().modified().unwrap(), then);
        assert_eq!(fs::read_to_string(from.join("sub/x.exe")).unwrap(), "x");
    }
}
