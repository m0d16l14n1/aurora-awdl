// SPDX-License-Identifier: GPL-2.0-only
//! Whether the screen of this session is locked, as logind has it.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
/// Until it is asked once more, and how often
const AGAIN: Duration = Duration::from_secs(1);
const TRIES: u32 = 10;

/// It ends when this is dropped.
pub struct LockWatch {
    bus: Connection,
    over: Arc<AtomicBool>,
}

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
        let (asking, over) = (conn.clone(), Arc::new(AtomicBool::new(false)));
        let ended = over.clone();
        thread::Builder::new().name("clip-screen".into()).spawn(move || {
            let (mut was, mut fails) = (false, 0);
            loop {
                // Any session may have changed, and in any way
                match is_locked(&asking) {
                    Ok(now) => {
                        fails = 0;
                        if now != was {
                            was = now;
                            locked(now);
                        }
                    }
                    Err(_) if ended.load(Ordering::Acquire) => return,
                    // The computer may just have woken up. The next news may be the next lock: not to be waited for.
                    Err(e) if fails < TRIES => {
                        log::debug!("is the screen locked? {e}");
                        fails += 1;
                        thread::sleep(AGAIN);
                        continue;
                    }
                    Err(e) => {
                        log::info!("Whether the screen is locked is not known: {e}");
                        fails = 0;
                        if std::mem::take(&mut was) {
                            locked(false);
                        }
                    }
                }
                if !matches!(block_on(std::future::poll_fn(|cx| Pin::new(&mut news).poll_next(cx))), Some(Ok(_))) {
                    break;
                }
            }
            // Nobody says any more that it is unlocked
            if was && !ended.load(Ordering::Acquire) {
                locked(false);
            }
        })?;
        Ok(LockWatch { bus: conn, over })
    }
}

impl Drop for LockWatch {
    fn drop(&mut self) {
        self.over.store(true, Ordering::Release);
        let _ = block_on(self.bus.clone().close());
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
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc::{RecvTimeoutError, channel};
    use zbus::{Message, Variant};

    #[test]
    fn locked_and_unlocked() {
        let Some(bus) = Bus::start() else { return eprintln!("no dbus-daemon: not tested") };
        let logind = block_on(Builder::address(bus.address()).build()).unwrap();
        let mut questions = MessageStream::from(&logind);
        block_on(logind.call_method(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", Some("org.freedesktop.DBus"), "RequestName", &(LOGIND, 4u32))).unwrap();
        let (state, asked, broken) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (conn, now, count, fails) = (logind.clone(), state.clone(), asked.clone(), broken.clone());
        thread::spawn(move || {
            while let Some(Ok(msg)) = block_on(std::future::poll_fn(|cx| Pin::new(&mut questions).poll_next(cx))) {
                let head = msg.header();
                if head.member().is_some_and(|m| m.as_str() == "Get") {
                    assert_eq!(arguments(&msg), [SESSION, "LockedHint"]);
                    let reply = if fails.load(Ordering::Acquire) > 0 {
                        fails.fetch_sub(1, Ordering::AcqRel);
                        Message::error(&head, "org.freedesktop.DBus.Error.NoReply").build(&("busy",)).unwrap()
                    } else {
                        Message::method_return(&head).build(&Variant::from(now.load(Ordering::Acquire))).unwrap()
                    };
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
        // An answer that does not come must not leave it locked for ever: the next news may be the next lock
        state.store(true, Ordering::Release);
        changed(SESSION);
        assert_eq!(told.recv(), Ok(true));
        broken.store(2, Ordering::Release);
        state.store(false, Ordering::Release);
        changed(SESSION);
        assert_eq!(told.recv_timeout(Duration::from_secs(10)), Ok(false));
        drop(watch);
        assert_eq!(told.recv_timeout(Duration::from_secs(5)), Err(RecvTimeoutError::Disconnected));

        // Nor does the end of the bus
        state.store(true, Ordering::Release);
        let (tell, told) = channel();
        let _watch = LockWatch::on(Builder::address(bus.address()), move |locked| tell.send(locked).unwrap()).unwrap();
        assert_eq!(told.recv(), Ok(true));
        drop(bus);
        assert_eq!(told.recv_timeout(Duration::from_secs(10)), Ok(false));
    }
}
