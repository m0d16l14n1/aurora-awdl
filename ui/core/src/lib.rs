// SPDX-License-Identifier: GPL-2.0-only
//! Everything behind the AWDL window, popup and widget that is not drawing.
//!
//! The interface (C++ and QML) starts a core, calls it by name with JSON arguments, and gets JSON
//! events back: awdl_core.h. What they are is in docs/ui.md.

pub mod app;
#[cfg(target_os = "linux")]
pub mod bus;
pub mod client;
pub mod clock;
mod demo;
#[cfg(target_os = "linux")]
mod desk;
#[cfg(target_os = "linux")]
mod hand;
mod helper;
mod paths;
mod pipe;
#[cfg(target_os = "linux")]
mod portal;
pub mod run;
pub mod text;

use serde_json::Value;
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};

pub type EventFn = unsafe extern "C" fn(user: *mut c_void, json: *const u8, len: usize);

struct User(*mut c_void);
// SAFETY: awdl_core.h asks for a pointer that may be used on another thread
unsafe impl Send for User {}

unsafe fn parse(json: *const u8, len: usize) -> Value {
    if json.is_null() {
        return Value::Null;
    }
    // SAFETY: the caller's promise in awdl_core.h
    serde_json::from_slice(unsafe { std::slice::from_raw_parts(json, len) }).unwrap_or(Value::Null)
}

/// # Safety
/// `options` is `len` bytes; `event` and `user` stay valid until awdl_core_free returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn awdl_core_new(options: *const u8, len: usize, event: EventFn, user: *mut c_void) -> *mut run::Core {
    let options = unsafe { parse(options, len) };
    let user = User(user);
    catch_unwind(AssertUnwindSafe(move || {
        let sink = Box::new(move |json: &str| {
            let user = &user;
            // SAFETY: the promise above
            unsafe { event(user.0, json.as_ptr(), json.len()) }
        });
        Box::into_raw(Box::new(run::Core::start(options, sink)))
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// `core` is from awdl_core_new and not freed; the two texts are as long as they say.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn awdl_core_call(core: *mut run::Core, name: *const u8, name_len: usize, args: *const u8, args_len: usize) {
    if core.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        let name = String::from_utf8_lossy(std::slice::from_raw_parts(name, name_len));
        (*core).call(&name, parse(args, args_len));
    }));
}

/// Waits for the core's thread: no event comes after this.
///
/// # Safety
/// `core` is from awdl_core_new and is not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn awdl_core_free(core: *mut run::Core) {
    if !core.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(unsafe { Box::from_raw(core) })));
    }
}
