// SPDX-License-Identifier: GPL-2.0-only
//! The time of day here, for "until 14:32". The C library knows the time zone on every system.

#[cfg(unix)]
pub fn local(unix: i64) -> (i32, i32) {
    let t = unix as libc::time_t;
    // SAFETY: localtime_r only writes the struct it is given
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&t, &mut tm) };
    (tm.tm_hour, tm.tm_min)
}

#[cfg(windows)]
pub fn local(unix: i64) -> (i32, i32) {
    unsafe extern "C" {
        fn _localtime64_s(tm: *mut [i32; 9], time: *const i64) -> i32;
    }
    let mut tm = [0i32; 9]; // sec, min, hour, ...
    // SAFETY: struct tm is nine ints in the Windows C library
    unsafe { _localtime64_s(&mut tm, &unix) };
    (tm[2], tm[1])
}
