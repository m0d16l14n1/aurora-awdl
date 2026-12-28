// SPDX-License-Identifier: GPL-2.0-only
//! Other programs: whether they are there, and what they say.

use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::thread;
use std::time::{Duration, Instant};

/// Where this program is, if it is installed
pub fn on_path(name: &str) -> Option<PathBuf> {
    let runs = |path: &PathBuf| {
        #[cfg(unix)]
        return path.metadata().is_ok_and(|m| m.is_file() && std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111 != 0);
        #[cfg(not(unix))]
        path.is_file()
    };
    std::env::split_paths(&std::env::var_os("PATH")?).map(|dir| dir.join(name)).find(runs)
}

/// Run it and take what it writes. If it is not done by then it is ended: what it wrote so far counts, but
/// it did not work.
pub fn ask(command: &mut Command, time: Duration) -> io::Result<(Vec<u8>, bool)> {
    let end = Instant::now() + time;
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let mut from = child.stdout.take().unwrap();
    let (tx, rx) = channel();
    // A program it started may keep the pipe open for longer than we want to wait
    thread::spawn(move || {
        let mut buf = vec![0; 64 << 10];
        while let Ok(n @ 1..) = from.read(&mut buf) {
            if tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut out = Vec::new();
    loop {
        match rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Ok(piece) => out.extend_from_slice(&piece),
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => break,
        }
    }
    Ok((out, ended(child, end)))
}

/// Run it and give it this to read. True if it worked.
pub fn tell(command: &mut Command, input: &[u8], time: Duration) -> io::Result<bool> {
    let end = Instant::now() + time;
    // Not a pipe for what it writes: one that stays to serve the clipboard would hold it open
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    let (mut to, input) = (child.stdin.take().unwrap(), input.to_vec());
    thread::spawn(move || to.write_all(&input));
    Ok(ended(child, end))
}

/// Did it end well, and in time?
fn ended(mut child: Child, end: Instant) -> bool {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < end => thread::sleep(Duration::from_millis(5)),
            _ => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    false
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn programs() {
        let sh = |script: &str| {
            let mut c = Command::new("sh");
            c.args(["-c", script]);
            c
        };
        let (long, short) = (Duration::from_secs(10), Duration::from_millis(300));
        assert_eq!(ask(&mut sh("printf abc"), long).unwrap(), (b"abc".to_vec(), true));
        assert_eq!(ask(&mut sh("printf abc; exit 3"), long).unwrap(), (b"abc".to_vec(), false));
        let began = Instant::now();
        assert_eq!(ask(&mut sh("printf abc; exec sleep 20"), short).unwrap(), (b"abc".to_vec(), false));
        assert_eq!(ask(&mut sh("printf abc; sleep 3 & exit 0"), short).unwrap(), (b"abc".to_vec(), true));
        assert!(tell(&mut sh("test $(wc -c) = 200000"), &[b'x'; 200_000], long).unwrap());
        assert!(tell(&mut sh("sleep 3 & exit 0"), b"", long).unwrap(), "does not wait for what it left behind");
        assert!(!tell(&mut sh("exec sleep 20"), b"", short).unwrap());
        assert!(began.elapsed() < Duration::from_secs(3));
        assert!(ask(&mut Command::new("/no/such/program"), long).is_err());
        assert!(on_path("sh").is_some() && on_path("no such program").is_none());
    }
}
