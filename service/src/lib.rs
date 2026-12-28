// SPDX-License-Identifier: GPL-2.0-only
//! AWDL file sharing without a screen: what the service and the `aurora-awdl` command are made of.

#[cfg(target_os = "linux")]
pub mod airplay;
pub mod archive;
pub mod ble;
pub mod bluetooth;
#[cfg(target_os = "linux")]
pub mod bluez;
#[cfg(target_os = "linux")]
pub mod bus;
pub mod cert;
#[cfg(target_os = "linux")]
pub mod clip;
pub mod companion;
pub mod dns;
pub mod engine;
pub mod error;
#[cfg(target_os = "linux")]
pub mod fds;
pub mod h3;
#[cfg(target_os = "linux")]
pub mod handoff;
pub mod http;
pub mod link;
pub mod logger;
pub mod mdns;
pub mod mover;
pub mod names;
#[cfg(target_os = "linux")]
pub mod outbox;
pub mod pipe;
pub mod plist;
pub mod program;
pub mod quic;
pub mod serve;
pub mod service;
#[cfg(target_os = "linux")]
pub mod session;
#[cfg(target_os = "linux")]
pub mod sidecar;
pub mod sock;
#[cfg(all(test, target_os = "linux"))]
mod testing;
pub mod tls;
pub mod tlv;
pub mod trust;
pub mod unheard;
pub mod upload;
pub mod user;
pub mod util;
pub mod web;

pub use error::{Error, Result};
