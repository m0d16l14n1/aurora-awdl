// SPDX-License-Identifier: GPL-2.0-only
//! What Apple devices of one account say to each other, as far as the shared clipboard needs it.
//!
//! After omclip (https://github.com/bydash-xyz/omclip), Copyright (c) 2026 Dash Shi, MIT License; its text is
//! in companion/LICENSE.

#[cfg(target_os = "linux")]
pub mod bulk;
pub mod crypto;
#[cfg(target_os = "linux")]
pub mod find;
pub mod identity;
pub mod opack;
pub mod pasteboard;
pub mod session;
