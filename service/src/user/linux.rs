// SPDX-License-Identifier: GPL-2.0-only
//! A user is a number here, and the moving is done by a child process that has become that user.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, lchown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::mover::{self, Moved};
use crate::{Error, Result};

/// The service's first argument when it is that child process: move what is in a folder,
const MOVE: &str = "--move-to-downloads";
/// or say how much there is room for. The standard input is a file on the disk that things would come from.
const ROOM: &str = "--room-in-downloads";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User(u32);

struct Account {
    name: CString,
    home: OsString,
    group: libc::gid_t,
}

impl User {
    /// None for root, which has no Downloads
    pub fn new(uid: u32) -> Option<User> {
        (uid != 0).then_some(User(uid))
    }

    /// Who typed `sudo`, if we run as root for somebody
    pub fn behind_sudo() -> Option<User> {
        // SAFETY: it only says who we are
        let root = unsafe { libc::geteuid() } == 0;
        let who = ["SUDO_UID", "PKEXEC_UID"].iter().filter(|_| root).find_map(|name| std::env::var(name).ok())?;
        User::parse(&who)
    }

    /// Do this on the disk with the user's rights instead of ours. What it makes is the user's, and no link in a
    /// folder of theirs leads us to where they could not go. It counts for this thread, and only for files.
    pub fn on_disk<T>(&self, job: impl FnOnce() -> T) -> Result<T> {
        let _until_the_end = Rights::of(self)?;
        Ok(job())
    }

    pub(super) fn parse(text: &str) -> Option<User> {
        User::new(text.parse().ok()?)
    }

    pub fn to_json(&self) -> Value {
        self.0.into()
    }

    pub(super) fn move_all(&self, from: &Path) -> Result<Moved> {
        let account = account(self.0)?;
        match std::fs::symlink_metadata(from)?.uid() {
            // Tried before. What the user can change by now must not lead us, who may do anything, somewhere else.
            owner if owner == self.0 => {}
            // SAFETY: a plain system call
            owner if owner == unsafe { libc::geteuid() } => give(from, self.0, account.group)?,
            _ => return Err(Error::bad("These files were given to another user")),
        }
        Ok(Moved::from_json(&self.child(&account, MOVE, Some(from), Stdio::null())?))
    }

    /// How many bytes may arrive in this folder of the service's so that they can be moved to the user's Downloads,
    /// too. None: as many as there is room for in here.
    pub fn room(&self, from: &Path) -> Result<Option<u64>> {
        let sample = File::options().read(true).write(true).custom_flags(libc::O_TMPFILE).mode(0o600).open(from)?;
        sample.write_all_at(&[7; 4096], 0)?;
        Ok(self.child(&account(self.0)?, ROOM, None, sample.into())?.as_u64())
    }

    /// Do one of our jobs as this user; returns what it said.
    fn child(&self, account: &Account, job: &str, arg: Option<&Path>, input: Stdio) -> Result<Value> {
        let groups = groups(account);
        let (uid, group) = (self.0, account.group);
        let user = OsStr::from_bytes(account.name.as_bytes());
        let mut child = Command::new("/proc/self/exe"); // also after an update has put another file in its place
        child.arg(job).args(arg).env_clear().env("HOME", &account.home).env("USER", user).env("PATH", "/usr/bin:/bin");
        child.current_dir("/").stdin(input);
        // SAFETY: nothing but system calls between fork and exec, and `groups` was made before
        unsafe {
            child.pre_exec(move || {
                let ok = libc::setgroups(groups.len() as _, groups.as_ptr()) == 0 && libc::setgid(group) == 0 && libc::setuid(uid) == 0;
                if ok { Ok(()) } else { Err(io::Error::last_os_error()) }
            });
        }
        let out = child.output()?;
        if !out.status.success() {
            let why = String::from_utf8_lossy(&out.stderr);
            return Err(Error::bad(why.trim().lines().last().map_or_else(|| out.status.to_string(), String::from)));
        }
        Ok(serde_json::from_slice(&out.stdout).map_err(io::Error::from)?)
    }
}

/// This thread has a user's rights to files until this is dropped
struct Rights {
    group: libc::gid_t,
    groups: Vec<libc::gid_t>,
}

impl Rights {
    fn of(user: &User) -> Result<Rights> {
        let account = account(user.0)?;
        let mut groups_now = vec![0; 1 << 16]; // the most there can be
        // SAFETY: there is room for so many, and the others only say who we are
        let (n, group) = unsafe { (libc::getgroups(groups_now.len() as _, groups_now.as_mut_ptr()), libc::getegid()) };
        groups_now.truncate(usize::try_from(n).map_err(|_| io::Error::last_os_error())?);
        let ours = Rights { group, groups: groups_now }; // dropped if something fails from here on
        set_rights(user.0, account.group, &groups(&account))?;
        Ok(ours)
    }
}

impl Drop for Rights {
    fn drop(&mut self) {
        // SAFETY: it only says who we are
        if let Err(e) = set_rights(unsafe { libc::geteuid() }, self.group, &self.groups) {
            log::error!("This thread keeps the rights of a user: {e}");
        }
    }
}

/// To files, for this thread. With a user's number the kernel takes away what root may do to files of others, and
/// gives it back with ours.
fn set_rights(uid: u32, group: libc::gid_t, groups: &[libc::gid_t]) -> io::Result<()> {
    // SAFETY: plain system calls. That of the C library would change the groups of all threads. The two others do not
    // say if they failed, only what was there before; -1 is nobody, and changes nothing.
    let done = unsafe {
        if libc::syscall(libc::SYS_setgroups, groups.len(), groups.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        libc::setfsgid(group);
        libc::setfsuid(uid);
        (libc::setfsuid(u32::MAX) as u32, libc::setfsgid(u32::MAX) as u32) == (uid, group)
    };
    if done { Ok(()) } else { Err(io::ErrorKind::PermissionDenied.into()) }
}

/// What the child process does. None: these are not the arguments of one.
pub fn as_user(args: &[String]) -> Option<Result<()>> {
    let (job, rest) = args.split_first()?;
    let answer = match (job.as_str(), rest) {
        (MOVE, [from]) => downloads_of(None).map(|to| mover::move_all(Path::new(from), &to).to_json()),
        (ROOM, []) => downloads_of(None).and_then(|to| Ok(mover::room(&io::stdin().as_fd().try_clone_to_owned()?.into(), &to)?.into())),
        _ => return None,
    };
    Some(answer.map(|answer| println!("{answer}")))
}

/// The home folder of this user, or else ours
pub fn home(of: Option<&User>) -> Result<PathBuf> {
    let home = match of {
        Some(user) => Some(account(user.0)?.home),
        None => std::env::var_os("HOME"),
    };
    home.map(PathBuf::from).filter(|h| h.is_absolute()).ok_or_else(|| Error::bad("The user has no home folder"))
}

/// Where this user keeps downloads, or else where we do
pub fn downloads_of(user: Option<&User>) -> Result<PathBuf> {
    let home = home(user)?;
    let read = || std::fs::read_to_string(home.join(".config/user-dirs.dirs")).unwrap_or_default();
    let config = match user {
        Some(user) => user.on_disk(read)?,
        None => read(),
    };
    Ok(downloads(&config, &home))
}

/// XDG_DOWNLOAD_DIR from user-dirs.dirs, else ~/Downloads. That file says the home folder where there is none.
fn downloads(config: &str, home: &Path) -> PathBuf {
    let set = config.lines().filter_map(|l| l.trim().strip_prefix("XDG_DOWNLOAD_DIR=")).next_back();
    let mut path = String::new();
    let set = set.unwrap_or_default().trim();
    let mut letters = set.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(set).chars();
    while let Some(c) = letters.next() {
        path.extend(if c == '\\' { letters.next() } else { Some(c) });
    }
    let path = match path.strip_prefix("$HOME") {
        Some(rest) => home.join(rest.trim_start_matches('/')),
        None => PathBuf::from(path),
    };
    if path.is_absolute() && path.components().ne(home.components()) { path } else { home.join("Downloads") }
}

/// Everything in there first, the folder itself last: until then nobody but us gets in.
fn give(path: &Path, uid: u32, group: libc::gid_t) -> io::Result<()> {
    if std::fs::symlink_metadata(path)?.is_dir() {
        for entry in std::fs::read_dir(path)? {
            give(&entry?.path(), uid, group)?;
        }
    }
    lchown(path, Some(uid), Some(group))
}

/// Of a user's name; a number is one already
pub fn uid(name: &str) -> Option<u32> {
    if let Ok(uid) = name.parse() {
        return Some(uid);
    }
    let name = CString::new(name).ok()?;
    let mut room = vec![0u8; 16 << 10];
    // SAFETY: as in account()
    unsafe {
        let mut entry: libc::passwd = std::mem::zeroed();
        let mut found = std::ptr::null_mut();
        libc::getpwnam_r(name.as_ptr(), &mut entry, room.as_mut_ptr().cast(), room.len(), &mut found);
        (!found.is_null()).then_some(entry.pw_uid)
    }
}

fn account(uid: u32) -> Result<Account> {
    let mut room = vec![0u8; 16 << 10];
    // SAFETY: getpwuid_r fills `entry` with pointers into `room`, which are only used while that is there
    unsafe {
        let mut entry: libc::passwd = std::mem::zeroed();
        let mut found = std::ptr::null_mut();
        let rc = libc::getpwuid_r(uid, &mut entry, room.as_mut_ptr().cast(), room.len(), &mut found);
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc).into());
        }
        if found.is_null() {
            return Err(Error::bad(format!("There is no user {uid} any more")));
        }
        Ok(Account {
            name: CStr::from_ptr(entry.pw_name).into(), group: entry.pw_gid,
            home: OsString::from_vec(CStr::from_ptr(entry.pw_dir).to_bytes().into()),
        })
    }
}

fn groups(account: &Account) -> Vec<libc::gid_t> {
    let mut n = 64;
    loop {
        let mut groups = vec![0; n as usize];
        let room = n;
        // SAFETY: the name ends with a zero, and `n` is how many numbers `groups` has room for
        let rc = unsafe { libc::getgrouplist(account.name.as_ptr(), account.group, groups.as_mut_ptr(), &mut n) };
        if rc >= 0 {
            groups.truncate(n as usize);
            return groups;
        }
        n = n.max(room * 2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_downloads_are() {
        let home = Path::new("/home/me");
        for (config, want) in [
            ("", "/home/me/Downloads"),
            ("XDG_DESKTOP_DIR=\"$HOME/Desktop\"\nXDG_DOWNLOAD_DIR=\"$HOME/Загрузки\"\n", "/home/me/Загрузки"),
            ("  XDG_DOWNLOAD_DIR=\"/data/In coming\"  ", "/data/In coming"),
            ("XDG_DOWNLOAD_DIR=\"$HOME/a \\\"b\\\"\"", "/home/me/a \"b\""),
            ("XDG_DOWNLOAD_DIR=\"$HOME\"", "/home/me/Downloads"),
            ("XDG_DOWNLOAD_DIR=\"$HOME/\"", "/home/me/Downloads"),
            ("#XDG_DOWNLOAD_DIR=\"$HOME/x\"", "/home/me/Downloads"),
            ("XDG_DOWNLOAD_DIR=\"somewhere\"", "/home/me/Downloads"),
        ] {
            assert_eq!(downloads(config, home), Path::new(want), "{config}");
        }
    }

    #[test]
    fn users() {
        assert_eq!(User::from_json(&Value::from(1000)), Some(User(1000)));
        assert_eq!(User::from_json(&User(1000).to_json()), Some(User(1000)));
        assert_eq!(User::from_json(&Value::from(0)), None);
        assert_eq!(User::from_json(&Value::Null), None);
        let account = account(0).unwrap();
        assert_eq!((account.name.to_bytes(), account.group), (b"root".as_slice(), 0));
        assert!(groups(&account).contains(&0));
        assert_eq!((uid("root"), uid("1000"), uid("nobody of that name")), (Some(0), Some(1000), None));
    }
}
