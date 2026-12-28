// SPDX-License-Identifier: GPL-2.0-only
//! Small things several modules need.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let t = text.as_bytes();
    if t.len() % 2 != 0 {
        return None;
    }
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    t.chunks(2).map(|p| Some(digit(p[0])? << 4 | digit(p[1])?)).collect()
}

pub fn base64(data: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for part in data.chunks(3) {
        let bits = part.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - part.len()));
        for i in 0..4 {
            out.push(if i <= part.len() { DIGITS[(bits >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

/// None if it is not base64; white space is allowed anywhere, as in a property list
pub fn unbase64(text: &str) -> Option<Vec<u8>> {
    let (mut out, mut held, mut bits) = (Vec::with_capacity(text.len() / 4 * 3), 0u32, 0);
    let mut chars = text.bytes().filter(|c| !c.is_ascii_whitespace());
    for c in chars.by_ref() {
        let digit = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        (held, bits) = (held << 6 | u32::from(digit), bits + 6);
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits) as u8);
        }
    }
    (bits != 6 && chars.all(|c| c == b'=')).then_some(out)
}

/// The start of what this says, for the log: another device may have sent it, and megabytes of it
pub fn brief(what: std::fmt::Arguments, bytes: usize) -> String {
    struct Brief(String, usize);
    impl std::fmt::Write for Brief {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            let room = self.1 - self.0.len();
            if text.len() <= room {
                self.0.push_str(text);
                return Ok(());
            }
            self.0.push_str(&text[..text.floor_char_boundary(room)]);
            self.1 = self.0.len();
            Err(std::fmt::Error) // the rest is not even made
        }
    }
    let mut brief = Brief(String::new(), bytes);
    if std::fmt::write(&mut brief, what).is_err() {
        brief.0.push('…');
    }
    brief.0
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&sha256(data))
}

/// Bytes nobody can guess
pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    fill_random(&mut out);
    out
}

#[cfg(unix)]
pub fn fill_random(out: &mut [u8]) {
    let mut done = 0;
    while done < out.len() {
        // SAFETY: the pointer and the length describe the rest of `out`
        let n = unsafe { libc::getrandom(out[done..].as_mut_ptr().cast(), out.len() - done, 0) };
        if n > 0 {
            done += n as usize;
        } else if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            panic!("no random numbers: {}", std::io::Error::last_os_error());
        }
    }
}

#[cfg(windows)]
pub fn fill_random(out: &mut [u8]) {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
    for part in out.chunks_mut(1 << 20) {
        // SAFETY: the pointer and the length describe `part`
        let rc = unsafe { BCryptGenRandom(std::ptr::null_mut(), part.as_mut_ptr(), part.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        assert!(rc >= 0, "no random numbers: {rc:#x}");
    }
}

/// For Windows: UTF-16 with a zero at the end
#[cfg(windows)]
pub fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    std::os::windows::ffi::OsStrExt::encode_wide(text.as_ref()).chain([0]).collect()
}

/// `n` random bytes in hex
pub fn token_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    fill_random(&mut buf);
    hex(&buf)
}

/// The same until the computer starts again, and then another one
pub fn boot_id() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| match std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        Ok(id) if !id.trim().is_empty() => id.trim().into(),
        _ => token_hex(16), // elsewhere: as long as we run
    })
}

/// The name in the settings of the desktop, else the one on the network
#[cfg(target_os = "linux")]
pub fn computer_name() -> String {
    let pretty = std::fs::read_to_string("/etc/machine-info").ok().and_then(|text| {
        let set = text.lines().find_map(|l| l.strip_prefix("PRETTY_HOSTNAME="))?.trim().trim_matches(['"', '\'']).to_string();
        (!set.is_empty()).then_some(set)
    });
    let host = || std::fs::read_to_string("/proc/sys/kernel/hostname").map(|h| h.trim().to_string()).unwrap_or_default();
    pretty.unwrap_or_else(host)
}

/// A folder that is gone with this, and that no other user can look into
pub struct TempDir(std::path::PathBuf);

impl TempDir {
    pub fn make() -> std::io::Result<TempDir> {
        let path = std::env::temp_dir().join(format!("aurora-awdl-{}", token_hex(8)));
        #[allow(unused_mut)]
        let mut how = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut how, 0o700);
        how.create(&path)?;
        Ok(TempDir(path))
    }

    #[cfg(test)]
    pub fn new() -> TempDir {
        Self::make().unwrap()
    }

    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Seconds since 1970
pub fn unix_time() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

/// A lock that a panic in another thread does not take away from us
pub trait Lock<T> {
    fn hold(&self) -> MutexGuard<'_, T>;
}

impl<T> Lock<T> for Mutex<T> {
    fn hold(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What this job gives. A panic in it is an error like others, so that whoever waits for the job hears of its end.
pub fn unless_it_panics<T>(job: impl FnOnce() -> crate::Result<T>) -> crate::Result<T> {
    catch_unwind(AssertUnwindSafe(job)).unwrap_or_else(|_| Err(crate::Error::bad("AWDL sharing has a bug here (its log says where)")))
}

/// Something that happens once, and that threads can wait for
#[derive(Default)]
pub struct Event {
    set: Mutex<bool>,
    changed: Condvar,
}

impl Event {
    pub fn set(&self) {
        *self.set.hold() = true;
        self.changed.notify_all();
    }

    pub fn is_set(&self) -> bool {
        *self.set.hold()
    }

    /// True if it has happened by then
    pub fn wait(&self, time: Duration) -> bool {
        *self.changed.wait_timeout_while(self.set.hold(), time, |set| !*set).unwrap_or_else(PoisonError::into_inner).0
    }
}

/// Time since the computer started, the time it slept included: ten minutes are to be over the next morning.
pub fn since_boot() -> Duration {
    clock::since_boot()
}

/// How much of that it slept
pub fn slept() -> Duration {
    clock::since_boot().saturating_sub(clock::awake())
}

#[cfg(unix)]
mod clock {
    use super::Duration;

    fn read(clock: libc::clockid_t) -> Duration {
        let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: the pointer leads to a timespec
        unsafe { libc::clock_gettime(clock, &mut t) };
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    }

    pub fn since_boot() -> Duration {
        #[cfg(target_os = "linux")]
        return read(libc::CLOCK_BOOTTIME);
        #[cfg(not(target_os = "linux"))]
        read(libc::CLOCK_MONOTONIC)
    }

    pub fn awake() -> Duration {
        read(libc::CLOCK_MONOTONIC)
    }
}

#[cfg(windows)]
mod clock {
    use super::Duration;
    use windows_sys::Win32::System::SystemInformation::GetTickCount64;
    use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;

    pub fn since_boot() -> Duration {
        // SAFETY: a plain system call
        Duration::from_millis(unsafe { GetTickCount64() })
    }

    pub fn awake() -> Duration {
        let mut t = 0u64; // in 100 ns
        // SAFETY: the pointer leads to a u64
        unsafe { QueryUnbiasedInterruptTime(&mut t) };
        Duration::from_nanos(t.saturating_mul(100))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_start_of_it() {
        assert_eq!(brief(format_args!("{:?}", ["a", "b"]), 10), r#"["a", "b"]"#);
        assert_eq!(brief(format_args!("{:?}", ["a", "b"]), 9), r#"["a", "b"…"#);
        assert_eq!(brief(format_args!("яяя"), 3), "я…");
        let long = serde_json::json!({"FileName": "x".repeat(1 << 24)});
        assert_eq!(brief(format_args!("{long}"), 20), r#"{"FileName":"xxxxxxx…"#);
    }
}
