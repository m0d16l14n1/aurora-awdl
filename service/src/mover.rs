// SPDX-License-Identifier: GPL-2.0-only
//! Puts what came in into somebody's Downloads. This runs with that user's rights, never with the service's.
//!
//! Nothing is replaced: where a name is taken the new file gets " (1)", " (2)"… before its ending, as on a
//! Mac. A file has its name only once it is whole, so after a stop halfway the next run does the rest.

use std::fs::{self, File, FileTimes};
use std::io;
use std::path::{Path, PathBuf};

use crate::archive::split_ending;

/// Move everything in `from` into `downloads`; returns where it is then.
pub fn move_all(from: &Path, downloads: &Path) -> io::Result<Vec<PathBuf>> {
    fs::create_dir_all(downloads)?;
    let mut all = fs::read_dir(from)?.map(|e| Ok(e?.path())).collect::<io::Result<Vec<_>>>()?;
    all.sort();
    let part = downloads.join(format!(".awdl-{}.part", from.file_name().unwrap_or_default().to_string_lossy()));
    all.iter().map(|path| move_one(path, downloads, &part)).collect()
}

fn move_one(path: &Path, downloads: &Path, part: &Path) -> io::Result<PathBuf> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    match place(path, downloads, &name) {
        Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {}
        done => return done,
    }
    // Another disk: copy next to the place, then rename
    remove(part)?;
    let placed = copy(path, part).and_then(|()| place(part, downloads, &name));
    if placed.is_err() {
        let _ = remove(part);
    } else {
        remove(path)?;
    }
    placed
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
        return File::options().write(true).open(to)?.set_times(FileTimes::new().set_modified(st.modified()?));
    }
    fs::create_dir(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        copy(&entry.path(), &to.join(entry.file_name()))?;
    }
    Ok(())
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
            let at = move_all(&from, &to).unwrap();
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
                all.spawn(move || move_all(&from, to).unwrap());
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
        copy(&from, &part).unwrap();
        assert_eq!(fs::read_to_string(part.join("sub/x")).unwrap(), "x");
        assert_eq!(fs::metadata(part.join("sub/x")).unwrap().modified().unwrap(), then);
        remove(&part).unwrap();
        remove(&part).unwrap();
        assert!(!part.exists());
    }
}
