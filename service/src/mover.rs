// SPDX-License-Identifier: GPL-2.0-only
//! Puts what came in into somebody's Downloads. This runs with that user's rights, never with the service's.
//!
//! Nothing is replaced: where a name is taken the new file gets " (1)", " (2)"… before its ending, as on a
//! Mac. A file has its name only once it is whole, so after a stop halfway the next run does the rest.

use std::fs::{self, File, FileTimes};
use std::io;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

#[cfg(unix)]
use crate::archive::room_on;
use crate::archive::{disk_space, fits, open_dir, split_ending};
use crate::{Error, Result};

/// What came of it
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Moved {
    /// Where the files are now
    pub files: Vec<PathBuf>,
    /// Why some of them, or all, are still where they were
    pub error: Option<String>,
    /// Something was copied to the other disk, and all of that for nothing
    pub in_vain: bool,
}

impl Moved {
    pub fn failed(why: impl ToString) -> Moved {
        Moved { error: Some(why.to_string()), ..Moved::default() }
    }

    /// For another process
    pub fn to_json(&self) -> Value {
        json!({"files": self.files, "error": self.error, "in_vain": self.in_vain})
    }

    pub fn from_json(v: &Value) -> Moved {
        Moved {
            files: v["files"].as_array().into_iter().flatten().filter_map(|f| f.as_str().map(PathBuf::from)).collect(),
            error: v["error"].as_str().map(String::from),
            in_vain: v["in_vain"] == true,
        }
    }
}

impl From<Vec<PathBuf>> for Moved {
    fn from(files: Vec<PathBuf>) -> Moved {
        Moved { files, ..Moved::default() }
    }
}

/// Move everything in `from` into `downloads`. What cannot be moved stays, and does not keep the rest from it.
pub fn move_all(from: &Path, downloads: &Path) -> Moved {
    let mut moved = Moved::default();
    let part = downloads.join(format!(".awdl-{}.part", from.file_name().unwrap_or_default().to_string_lossy()));
    let all = fs::create_dir_all(downloads).and_then(|()| fs::read_dir(from)?.map(|e| Ok(e?.path())).collect::<io::Result<Vec<_>>>());
    let mut failed = |e: Error| {
        moved.error.get_or_insert_with(|| format!("{}: {e}", downloads.display()));
    };
    match all {
        Ok(mut all) => {
            all.sort();
            for path in all {
                match move_one(&path, downloads, &part, &mut moved.in_vain) {
                    Ok(now) => moved.files.push(now),
                    Err(e) => failed(e),
                }
            }
        }
        Err(e) => failed(e.into()),
    }
    moved
}

fn move_one(path: &Path, downloads: &Path, part: &Path, in_vain: &mut bool) -> Result<PathBuf> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    match place(path, downloads, &name) {
        Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {}
        done => return Ok(done?),
    }
    // Another disk: copy next to the place, then rename. Not before we know that it fits: this may be tried often.
    remove(part)?;
    let files = files(path)?;
    let biggest = files.iter().max_by_key(|(_, size)| size).and_then(|(file, _)| File::open(file).ok());
    if !biggest.is_some_and(|file| clones(&file, downloads)) {
        fits(files.iter().map(|(_, size)| size).sum(), disk_space(downloads)?.0)?;
    }
    let placed = copy(path, part).and_then(|()| place(part, downloads, &name));
    if placed.is_err() {
        *in_vain = true;
        let _ = remove(part);
    } else if let Err(e) = remove(path) {
        log::warn!("{}: {e}", path.display()); // it has arrived all the same
    }
    Ok(placed?)
}

/// All files in there, or this one, and their sizes
fn files(path: &Path) -> io::Result<Vec<(PathBuf, u64)>> {
    let st = fs::symlink_metadata(path)?;
    if !st.is_dir() {
        return Ok(vec![(path.into(), st.len())]);
    }
    let mut all = Vec::new();
    for entry in fs::read_dir(path)? {
        all.extend(files(&entry?.path())?);
    }
    Ok(all)
}

/// How many bytes may arrive beside `sample`, a file of the service's, so that they can be copied into
/// `downloads`, too. None: as many as there is room for there, since a copy takes none.
#[cfg(unix)]
pub fn room(sample: &File, downloads: &Path) -> Result<Option<u64>> {
    use std::os::unix::fs::MetadataExt;
    fs::create_dir_all(downloads)?;
    if clones(sample, downloads) {
        return Ok(None);
    }
    let same_disk = sample.metadata()?.dev() == fs::metadata(downloads)?.dev();
    Ok(Some(room_on(disk_space(downloads)?, if same_disk { 2 } else { 1 }))) // there twice until it is copied
}

/// Does a copy of this file in there share its place on the disk with it? We try, with a file without a name.
#[cfg(target_os = "linux")]
fn clones(file: &File, dir: &Path) -> bool {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    File::options().write(true).custom_flags(libc::O_TMPFILE).mode(0o600).open(dir).is_ok_and(|new| {
        // SAFETY: both files are open until after the call
        unsafe { libc::ioctl(new.as_raw_fd(), libc::FICLONE as _, file.as_raw_fd()) == 0 }
    })
}

#[cfg(not(target_os = "linux"))]
fn clones(_: &File, _: &Path) -> bool {
    false
}

/// Give it a name that is free. Another transfer may want the same one at this moment.
fn place(ready: &Path, downloads: &Path, name: &str) -> io::Result<PathBuf> {
    loop {
        let target = free_name(downloads, name);
        match rename_new(ready, &target) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            done => return done.map(|()| target),
        }
    }
}

fn free_name(dir: &Path, name: &str) -> PathBuf {
    let free = |path: &PathBuf| fs::symlink_metadata(path).is_err();
    let (stem, ending) = split_ending(name);
    let next = (1..).map(|n| dir.join(format!("{stem} ({n}){ending}")));
    std::iter::once(dir.join(name)).chain(next).find(free).unwrap()
}

/// Rename, but never over something. rename() does that, so the name is taken first.
#[cfg(unix)]
fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    let dir = fs::symlink_metadata(from)?.is_dir();
    if dir {
        fs::create_dir(to)?;
    } else {
        File::create_new(to)?;
    }
    fs::rename(from, to).inspect_err(|_| {
        let _ = if dir { fs::remove_dir(to) } else { fs::remove_file(to) };
    })
}

#[cfg(windows)]
fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    use crate::util::wide;
    // SAFETY: both names end with a zero
    let ok = unsafe { windows_sys::Win32::Storage::FileSystem::MoveFileExW(wide(from).as_ptr(), wide(to).as_ptr(), 0) };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// fs::copy() clones where the disk can, so that is done at once and takes no space.
fn copy(from: &Path, to: &Path) -> io::Result<()> {
    let st = fs::symlink_metadata(from)?;
    if !st.is_dir() {
        fs::copy(from, to)?;
        return set_date(&File::options().write(true).open(to)?, &st);
    }
    fs::create_dir(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        copy(&entry.path(), &to.join(entry.file_name()))?;
    }
    set_date(&open_dir(to)?, &st) // now that nothing more is put into it
}

fn set_date(new: &File, old: &fs::Metadata) -> io::Result<()> {
    new.set_times(FileTimes::new().set_modified(old.modified()?))
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(st) if st.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TempDir;

    fn names(dir: &Path) -> Vec<String> {
        let mut all: Vec<String> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        all.sort();
        all
    }

    #[test]
    fn nothing_is_replaced() {
        let dir = TempDir::new();
        let (from, to) = (dir.path().join("t1-abc"), dir.path().join("there/Downloads"));
        for round in ["one", "two", "three"] {
            fs::create_dir_all(from.join("folder/sub")).unwrap();
            for name in ["a.tar.gz", ".hidden", "no ending", "folder/sub/x"] {
                fs::write(from.join(name), round).unwrap();
            }
            let Moved { files: at, error: None, .. } = move_all(&from, &to) else { panic!("not everything was moved") };
            assert_eq!(at.len(), 4);
            assert!(at.iter().all(|p| p.exists()));
            assert_eq!(fs::read_to_string(at.iter().find(|p| p.to_string_lossy().contains("a.tar")).unwrap()).unwrap(), round);
        }
        assert_eq!(names(&from), [""; 0]);
        assert_eq!(names(&to), [
            ".hidden", ".hidden (1)", ".hidden (2)", "a.tar (1).gz", "a.tar (2).gz", "a.tar.gz", "folder", "folder (1)", "folder (2)",
            "no ending", "no ending (1)", "no ending (2)",
        ]);
        assert_eq!(fs::read_to_string(to.join("folder (1)/sub/x")).unwrap(), "two");
    }

    #[test]
    fn many_at_once() {
        let dir = TempDir::new();
        let to = dir.path().join("Downloads");
        std::thread::scope(|all| {
            for i in 0..8 {
                let (from, to) = (dir.path().join(format!("t{i}")), &to);
                fs::create_dir(&from).unwrap();
                fs::write(from.join("same.txt"), i.to_string()).unwrap();
                all.spawn(move || assert_eq!(move_all(&from, to).error, None));
            }
        });
        let mut all: Vec<String> = names(&to).iter().map(|n| fs::read_to_string(to.join(n)).unwrap()).collect();
        all.sort();
        assert_eq!(all, (0..8).map(|i| i.to_string()).collect::<Vec<_>>());
    }

    #[test]
    fn to_another_disk() {
        let dir = TempDir::new();
        let (from, part) = (dir.path().join("t1"), dir.path().join(".part"));
        fs::create_dir_all(from.join("sub")).unwrap();
        fs::write(from.join("sub/x"), "x").unwrap();
        let then = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        File::options().write(true).open(from.join("sub/x")).unwrap().set_modified(then).unwrap();
        open_dir(&from.join("sub")).unwrap().set_modified(then).unwrap();
        copy(&from, &part).unwrap();
        assert_eq!(fs::metadata(part.join("sub")).unwrap().modified().unwrap(), then);
        assert_eq!(fs::read_to_string(part.join("sub/x")).unwrap(), "x");
        assert_eq!(fs::metadata(part.join("sub/x")).unwrap().modified().unwrap(), then);
        remove(&part).unwrap();
        remove(&part).unwrap();
        assert!(!part.exists());
    }
    #[test]
    fn what_cannot_be_moved_stays() {
        let dir = TempDir::new();
        let (from, to) = (dir.path().join("t1"), dir.path().join("Downloads"));
        fs::create_dir(&from).unwrap();
        fs::write(from.join("a"), "a").unwrap();
        fs::write(&to, "a file").unwrap();
        let moved = move_all(&from, &to);
        assert!(moved.files.is_empty() && moved.error.as_ref().unwrap().starts_with(&to.display().to_string()), "{moved:?}");
        assert_eq!(Moved::from_json(&moved.to_json()), moved);
        fs::remove_file(&to).unwrap();
        let moved = move_all(&from, &to);
        assert_eq!(moved, Moved::from(vec![to.join("a")]));
        assert_eq!(Moved::from_json(&moved.to_json()), moved);
    }

    #[test]
    #[cfg(unix)] // elsewhere such a path is too long in any case
    fn one_that_cannot_be_moved() {
        let dir = TempDir::new();
        let (from, to) = (dir.path().join("t1"), dir.path().join("Downloads"));
        let long = "n".repeat(255); // no room for a " (1)"
        for at in [&from, &to] {
            fs::create_dir(at).unwrap();
            fs::write(at.join(&long), "x").unwrap();
        }
        fs::write(from.join("z"), "z").unwrap();
        let moved = move_all(&from, &to);
        assert_eq!(moved.files, [to.join("z")]);
        assert!(moved.error.is_some());
        assert_eq!(names(&from), [long]);
    }

    #[test]
    #[cfg(unix)]
    fn room_for_what_comes() {
        let dir = TempDir::new();
        let path = dir.path().join("sample");
        fs::write(&path, [7; 4096]).unwrap();
        let (sample, to) = (File::open(&path).unwrap(), dir.path().join("Downloads"));
        let room = room(&sample, &to).unwrap();
        assert!(to.is_dir());
        assert_eq!(room.is_none(), clones(&sample, &to));
        assert!(room.is_none_or(|bytes| bytes <= disk_space(&to).unwrap().0 / 2)); // the same disk
        assert_eq!(names(&to), [""; 0]);
        assert!(super::room(&sample, &path).is_err());
    }

    #[test]
    fn files_and_their_sizes() {
        let dir = TempDir::new();
        fs::create_dir_all(dir.path().join("a/b")).unwrap();
        fs::write(dir.path().join("a/b/c"), "123").unwrap();
        fs::write(dir.path().join("a/d"), "12").unwrap();
        let mut all = files(dir.path()).unwrap();
        all.sort();
        assert_eq!(all, [(dir.path().join("a/b/c"), 3), (dir.path().join("a/d"), 2)]);
    }
}
