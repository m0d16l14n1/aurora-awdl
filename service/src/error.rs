// SPDX-License-Identifier: GPL-2.0-only
//! One error type. Its text is written for the user: it ends up in the window.

use std::{fmt, io};

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug)]
pub enum Error {
    /// What came from the other device, or from the caller, is not usable
    Bad(String),
    Io(io::Error),
    /// The user stopped it
    Cancelled,
    /// The person at the other end said no
    Declined,
}

impl Error {
    pub fn bad(text: impl Into<String>) -> Self {
        Error::Bad(text.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Bad(text) => f.write_str(text),
            Error::Io(e) => f.write_str(e.to_string().split(" (os error").next().unwrap_or_default()),
            Error::Cancelled => f.write_str("cancelled"),
            Error::Declined => f.write_str("the other device declined the transfer"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        match e {
            Error::Io(e) => e,
            other => io::Error::other(other.to_string()),
        }
    }
}
