// SPDX-License-Identifier: GPL-2.0-only
//! AWDL file sharing without a screen: what the service and the `aurora-awdl` command are made of.

pub mod archive;
pub mod ble;
pub mod bluetooth;
#[cfg(target_os = "linux")]
pub mod bluez;
#[cfg(target_os = "linux")]
pub mod bus;
pub mod cert;
pub mod companion;
pub mod dns;
pub mod engine;
pub mod error;
#[cfg(target_os = "linux")]
pub mod fds;
pub mod h3;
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
pub mod quic;
pub mod service;
pub mod sock;
pub mod tls;
pub mod tlv;
pub mod trust;
pub mod upload;
pub mod user;
pub mod util;

pub use error::{Error, Result};
