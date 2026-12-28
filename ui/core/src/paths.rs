// SPDX-License-Identifier: GPL-2.0-only
//! Files as programs name them: drag and drop and file managers give file:// addresses.

use std::path::{Path, PathBuf};

/// A path from a file:// address, an absolute path, or one relative to `cwd`. Other addresses: None.
pub fn from_url(text: &str, cwd: &str) -> Option<PathBuf> {
    let Some(rest) = text.strip_prefix("file:") else {
        if text.contains("://") {
            return None;
        }
        return (!text.is_empty()).then(|| Path::new(cwd).join(text));
    };
    let path = match rest.strip_prefix("//") {
        Some(r) if cfg!(windows) && !r.starts_with('/') => format!("//{r}"), // a share: file://server/dir
        Some(r) => r[r.find('/')?..].to_string(),                            // file:///x, file://host/x
        None => rest.to_string(),
    };
    let mut bytes = Vec::with_capacity(path.len());
    let mut it = path.bytes();
    while let Some(c) = it.next() {
        bytes.push(if c == b'%' {
            let hex = [it.next()?, it.next()?];
            u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?
        } else {
            c
        });
    }
    if bytes.contains(&0) {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
    }
    #[cfg(not(unix))]
    {
        let s = String::from_utf8(bytes).ok()?;
        let s = if s.as_bytes().get(2) == Some(&b':') { s.trim_start_matches('/').to_string() } else { s }; // /C:/x
        Some(PathBuf::from(s.replace('/', "\\")))
    }
}

pub fn to_url(path: &Path) -> String {
    #[cfg(unix)]
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).to_vec();
    #[cfg(not(unix))]
    let bytes = path.to_string_lossy().replace('\\', "/").into_bytes();
    let mut out = String::from(if bytes.starts_with(b"//") { "file:" } else if bytes.starts_with(b"/") { "file://" } else { "file:///" });
    for c in bytes {
        if c.is_ascii_alphanumeric() || b"/-_.~:".contains(&c) {
            out.push(c as char);
        } else {
            out += &format!("%{c:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn addresses() {
        let same = |url: &str, path: &str| assert_eq!(from_url(url, "/home/x"), Some(PathBuf::from(path)), "{url}");
        same("file:///tmp/a%20b%23.txt", "/tmp/a b#.txt");
        same("file://host/tmp/a", "/tmp/a");
        same("file:/tmp/a", "/tmp/a");
        same("/tmp/100%.txt", "/tmp/100%.txt");
        same("a/b", "/home/x/a/b");
        assert_eq!(from_url("https://example.org/a", "/"), None);
        assert_eq!(from_url("file:///a%2", "/"), None);
        assert_eq!(from_url("file:///a%00b", "/"), None);
        assert_eq!(from_url("", "/"), None);
        for p in ["/tmp/a b#?%.txt", "/tmp/Ünï/👍.png"] {
            assert_eq!(from_url(&to_url(Path::new(p)), "/"), Some(PathBuf::from(p)));
        }
    }
}
