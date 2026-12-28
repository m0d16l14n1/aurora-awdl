// SPDX-License-Identifier: GPL-2.0-only
//! Where log lines go: standard error, or a file for a program that has no such thing.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use log::{Level, LevelFilter, Log, Metadata, Record};

use crate::util::{Lock, unix_time};

/// A log that has grown this big is put aside, and the one put aside before it is gone
const OLD_AT: u64 = 2 << 20;

struct LogFile {
    path: PathBuf,
    /// None only for a moment, or if it cannot be opened
    file: Option<File>,
    size: u64,
}

impl LogFile {
    fn open(path: &Path) -> Option<LogFile> {
        let file = File::options().create(true).append(true).open(path).ok()?;
        Some(LogFile { path: path.into(), size: file.metadata().map_or(0, |m| m.len()), file: Some(file) })
    }

    fn write(&mut self, line: &str) -> std::io::Result<()> {
        if self.size > OLD_AT {
            self.file = None; // Windows renames no file that is open
            let _ = std::fs::rename(&self.path, self.path.with_extension("old.log"));
        }
        if self.file.is_none() && let Some(new) = LogFile::open(&self.path) {
            *self = new;
        }
        let Some(file) = &mut self.file else { return Ok(()) };
        self.size += line.len() as u64;
        file.write_all(line.as_bytes())
    }
}

struct Logger {
    /// The journal knows the time, and wants to know how bad it is
    journal: bool,
    file: Option<Mutex<LogFile>>,
}

/// `verbose`: everything of ours; other crates only when something is wrong
pub fn start(verbose: bool, file: Option<&Path>) {
    let file = file.and_then(LogFile::open).map(Mutex::new);
    let journal = file.is_none() && std::env::var_os("JOURNAL_STREAM").is_some();
    if log::set_boxed_logger(Box::new(Logger { journal, file })).is_ok() {
        log::set_max_level(if verbose { LevelFilter::Debug } else { LevelFilter::Info });
    }
}

impl Log for Logger {
    fn enabled(&self, about: &Metadata) -> bool {
        about.target().starts_with("awdl") || about.target().starts_with("aurora_awdl") || about.level() <= Level::Warn
    }

    fn log(&self, r: &Record) {
        if !self.enabled(r.metadata()) {
            return;
        }
        let line = if self.journal {
            let level = match r.level() {
                Level::Error => 3,
                Level::Warn => 4,
                Level::Info => 6,
                Level::Debug | Level::Trace => 7,
            };
            format!("<{level}>{}\n", r.args().to_string().replace('\n', " "))
        } else {
            format!("{} {:5} {}\n", clock(unix_time()), r.level(), r.args())
        };
        // Written at once, or the lines of two threads would mix. There is nobody to tell when it fails.
        let _ = match &self.file {
            Some(file) => file.hold().write(&line),
            None => std::io::stderr().write_all(line.as_bytes()),
        };
    }

    fn flush(&self) {}
}

/// Date and time in UTC
fn clock(time: f64) -> String {
    let (days, secs) = ((time as u64) / 86400, (time as u64) % 86400);
    // Days since 1 March of the year 0, in eras of 400 years: the leap day is a year's last one there
    let day = days + 719_468;
    let (era, day) = (day / 146_097, day % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let (day, month) = (day - (153 * month + 2) / 5 + 1, if month < 10 { month + 3 } else { month - 9 });
    let year = era * 400 + year + u64::from(month <= 2);
    format!("{year}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z", secs / 3600, secs / 60 % 60, secs % 60, (time.fract() * 1000.0) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TempDir;

    #[test]
    fn a_long_log_is_put_aside() {
        let dir = TempDir::new();
        let (path, old) = (dir.path().join("service.log"), dir.path().join("service.old.log"));
        std::fs::write(&path, "of before\n").unwrap();
        let mut log = LogFile::open(&path).unwrap();
        let line = "x".repeat(99_999) + "\n";
        for _ in 0..100 {
            log.write(&line).unwrap();
        }
        let size = |path: &Path| path.metadata().unwrap().len();
        assert!(size(&path) <= OLD_AT + 100_000 && size(&old) <= OLD_AT + 100_000);
        assert!(!std::fs::read_to_string(&old).unwrap().contains("of before"));
        log.write("the last\n").unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().ends_with("the last\n"));
    }

    #[test]
    fn dates() {
        for (time, want) in [
            (0.0, "1970-01-01T00:00:00.000Z"), (951_782_400.0, "2000-02-29T00:00:00.000Z"), (951_868_800.5, "2000-03-01T00:00:00.500Z"),
            (1_798_761_599.0, "2026-12-31T23:59:59.000Z"), (1_798_761_600.0, "2027-01-01T00:00:00.000Z"), (4_107_542_400.0, "2100-03-01T00:00:00.000Z"),
        ] {
            assert_eq!(clock(time), want);
        }
    }
}
