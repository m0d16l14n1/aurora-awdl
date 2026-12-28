// SPDX-License-Identifier: GPL-2.0-only
//! The desktop's own dialog for files, through its portal: Plasma's in Plasma, GTK's in GNOME, and
//! what the user has set up elsewhere. Qt would show those only in a program with QtWidgets.

use crate::app::Msg;
use crate::bus::arguments;
use crate::run::{To, thread};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zbus::message::Type;
use zbus::{Connection, MessageStream, Variant};

const PORTAL: &str = "org.freedesktop.portal.Desktop";
const PATH: &str = "/org/freedesktop/portal/desktop";
const REQUEST: &str = "org.freedesktop.portal.Request";

pub struct Ask {
    pub number: u64,
    pub folder: bool,
    pub title: String,
    pub accept: String,
}

/// The dialog that is open: its connection and its name there
type Open = Arc<Mutex<Option<(Connection, String)>>>;

#[derive(Default)]
pub struct Portal(Open);

impl Portal {
    /// Answers with Msg::Chosen. One that is still open is closed: it may be behind other windows.
    pub fn choose(&self, ask: Ask, to: To) {
        let (open, number) = (self.0.clone(), ask.number);
        thread("awdl-dialog", move || {
            let old = open.lock().unwrap().take();
            if let Some((conn, path)) = old {
                let _ = zbus::block_on(conn.call_method(Some(PORTAL), path.as_str(), Some(REQUEST), "Close", &()));
                let _ = zbus::block_on(conn.close());
            }
            let files = zbus::block_on(dialog(&ask, &open)).inspect_err(|e| eprintln!("aurora-awdl: no dialog from the desktop: {e}"));
            to.send(Msg::Chosen { number, files: files.ok() });
        });
    }
}

async fn dialog(ask: &Ask, open: &Open) -> zbus::Result<Vec<String>> {
    let conn = Connection::session().await?;
    let mut stream = MessageStream::from(&conn);
    let rule = format!("type='signal',sender='{PORTAL}',interface='{REQUEST}',member='Response'");
    conn.call_method(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", Some("org.freedesktop.DBus"), "AddMatch", &(rule,)).await?;
    let options = HashMap::from([
        ("accept_label", Variant::from(ask.accept.as_str())),
        ("multiple", Variant::from(!ask.folder)),
        ("directory", Variant::from(ask.folder)),
        ("modal", Variant::from(false)),
    ]);
    let reply = conn.call_method(Some(PORTAL), PATH, Some("org.freedesktop.portal.FileChooser"), "OpenFile", &("", ask.title.as_str(), options)).await?;
    let request = arguments(&reply).first().and_then(Value::as_str).unwrap_or("").to_string();
    *open.lock().unwrap() = Some((conn.clone(), request.clone()));
    while let Some(msg) = std::future::poll_fn(|cx| futures_core::Stream::poll_next(std::pin::Pin::new(&mut stream), cx)).await {
        let msg = msg?;
        let head = msg.header();
        if head.message_type() != Type::Signal || head.path().is_none_or(|p| p.as_str() != request) {
            continue;
        }
        open.lock().unwrap().take_if(|(_, path)| *path == request);
        // 0: chosen, 1: the user said no, 2: it ended in another way
        let args = arguments(&msg);
        let files = args.get(1).and_then(|r| r["uris"].as_array()).cloned().unwrap_or_default();
        return Ok(files.iter().filter_map(|f| f.as_str().map(String::from)).collect());
    }
    Err(zbus::Error::Failure("it was closed".into()))
}
