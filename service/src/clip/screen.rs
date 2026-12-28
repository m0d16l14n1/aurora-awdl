// SPDX-License-Identifier: GPL-2.0-only
//! Whether the screen of this session is locked, as logind has it.

use std::pin::Pin;
use std::thread;
use std::time::Duration;

use awdl_ui_core::bus::arguments;
use futures_core::Stream;
use zbus::connection::Builder;
use zbus::{Connection, MessageStream, block_on};

use crate::Result;

const LOGIND: &str = "org.freedesktop.login1";
/// Of the program that asks; of its user, if it is not part of a session
const PATH: &str = "/org/freedesktop/login1/session/auto";
const SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const ANSWER: Duration = Duration::from_secs(5);

/// It ends when this is dropped.
pub struct LockWatch(Connection);

impl LockWatch {
    /// `locked` is called each time the screen is locked and unlocked, and at once if it is locked now.
    pub fn start(locked: impl Fn(bool) + Send + 'static) -> Result<LockWatch> {
        Self::on(Builder::system(), locked)
    }

    fn on(bus: Builder, locked: impl Fn(bool) + Send + 'static) -> Result<LockWatch> {
        let failed = |e: zbus::Error| crate::Error::bad(format!("the system's message bus: {e}"));
        let conn = block_on(bus.method_timeout(ANSWER).build()).map_err(failed)?;
        let rule = format!("type='signal',sender='{LOGIND}',interface='{PROPERTIES}',member='PropertiesChanged',arg0='{SESSION}'");
        let mut news = block_on(MessageStream::for_match_rule(rule.as_str(), &conn, None)).map_err(failed)?;
        let asking = conn.clone();
        thread::Builder::new().name("clip-screen".into()).spawn(move || {
            let mut was = false;
            loop {
                // Any session may have changed, and in any way
                match is_locked(&asking) {
                    Ok(now) if now != was => {
                        was = now;
                        locked(now);
                    }
                    Ok(_) => {}
                    Err(e) => log::debug!("is the screen locked? {e}"),
                }
                if !matches!(block_on(std::future::poll_fn(|cx| Pin::new(&mut news).poll_next(cx))), Some(Ok(_))) {
                    return;
                }
            }
        })?;
        Ok(LockWatch(conn))
    }
}

impl Drop for LockWatch {
    fn drop(&mut self) {
        let _ = block_on(self.0.clone().close());
    }
}

fn is_locked(bus: &Connection) -> zbus::Result<bool> {
    let said = block_on(bus.call_method(Some(LOGIND), PATH, Some(PROPERTIES), "Get", &(SESSION, "LockedHint")))?;
    Ok(arguments(&said).first().is_some_and(|locked| *locked == true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clip::wait_for;
    use crate::testing::Bus;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc::{RecvTimeoutError, channel};
    use zbus::{Message, Variant};

    #[test]
    fn locked_and_unlocked() {
        let Some(bus) = Bus::start() else { return eprintln!("no dbus-daemon: not tested") };
        let logind = block_on(Builder::address(bus.address()).build()).unwrap();
        let mut questions = MessageStream::from(&logind);
        block_on(logind.call_method(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", Some("org.freedesktop.DBus"), "RequestName", &(LOGIND, 4u32))).unwrap();
        let (state, asked) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicUsize::new(0)));
        let (conn, now, count) = (logind.clone(), state.clone(), asked.clone());
        thread::spawn(move || {
            while let Some(Ok(msg)) = block_on(std::future::poll_fn(|cx| Pin::new(&mut questions).poll_next(cx))) {
                let head = msg.header();
                if head.member().is_some_and(|m| m.as_str() == "Get") {
                    assert_eq!(arguments(&msg), [SESSION, "LockedHint"]);
                    let reply = Message::method_return(&head).build(&Variant::from(now.load(Ordering::Acquire))).unwrap();
                    count.fetch_add(1, Ordering::AcqRel);
                    block_on(conn.send(&reply)).unwrap();
                }
            }
        });
        let changed = |interface: &str| {
            let what: (&str, HashMap<&str, Variant>, Vec<&str>) = (interface, HashMap::new(), vec!["LockedHint"]);
            block_on(logind.emit_signal(None::<&str>, "/org/freedesktop/login1/session/_32", PROPERTIES, "PropertiesChanged", &what)).unwrap();
        };
        let (tell, told) = channel();
        let watch = LockWatch::on(Builder::address(bus.address()), move |locked| tell.send(locked).unwrap()).unwrap();
        assert_eq!(told.recv(), Ok(true));
        changed(SESSION); // something else about it
        wait_for("question", || asked.load(Ordering::Acquire) == 2);
        state.store(false, Ordering::Release);
        changed("org.freedesktop.login1.User");
        changed(SESSION);
        assert_eq!(told.recv(), Ok(false));
        assert_eq!(asked.load(Ordering::Acquire), 3, "only what is about a session counts");
        drop(watch);
        assert_eq!(told.recv_timeout(Duration::from_secs(5)), Err(RecvTimeoutError::Disconnected));
    }
}
