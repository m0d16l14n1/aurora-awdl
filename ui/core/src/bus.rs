// SPDX-License-Identifier: GPL-2.0-only
//! aurora-awdld on Linux: the D-Bus service org.aurora.Awdl1.
//!
//! One thread reads everything from the bus in the order it came, replies and signals alike, so a
//! reply can never overtake a newer signal. Calls are sent from the core's thread and wait for
//! their reply here for as long as it takes: polkit may be asking for a password meanwhile.

use crate::app::Msg;
use crate::hand::Handover;
use crate::run::{Service, To};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zbus::message::{Flags, Message, Type};
use zbus::{Connection, MessageStream, Structure, Variant};

const NAME: &str = "org.aurora.Awdl1";
const PATH: &str = "/org/aurora/Awdl1";
const DBUS: &str = "org.freedesktop.DBus";
/// All that Msg::Up tells, and the calls that say it
const ALL: [(&str, &str); 6] = [("state", "GetState"), ("trusted", "GetTrusted"), ("contacts", "GetContacts"),
                                ("peers", "GetPeers"), ("offers", "GetOffers"), ("transfers", "GetTransfers")];

/// The tag of our own call that finds out whether we may use the service now
const MAY_WE: u64 = 0;

struct Pending {
    tag: u64,
    files: Option<Handover>,
}

#[derive(Default)]
struct Shared {
    conn: Option<Connection>,
    calls: HashMap<NonZeroU32, Pending>,
}

pub struct Bus {
    shared: Arc<Mutex<Shared>>,
    to: To,
}

impl Bus {
    /// `ask`: polkit may ask for a password at once, and not only when the user does something
    pub fn start(session: bool, ask: bool, to: To) -> Bus {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let bus = Bus { shared: shared.clone(), to: to.clone() };
        crate::run::thread("awdl-bus", move || {
            let mut said = String::new();
            loop {
                let end = zbus::block_on(listen(session, ask, &shared, &to));
                let lost: Vec<Pending> = {
                    let mut s = shared.lock().unwrap();
                    s.conn = None;
                    s.calls.drain().map(|c| c.1).collect()
                };
                for call in lost {
                    to.send(Msg::Reply { tag: call.tag, result: Err("The service went away".into()) });
                }
                let why = end.err().map_or("The system’s message bus went away".to_string(), |e| e.to_string());
                if why != said && !to.send(Msg::Down(why.clone())) {
                    return;
                }
                said = why;
                if to.wait(Duration::from_secs(5)) {
                    return;
                }
            }
        });
        bus
    }

    fn post(&self, tag: u64, msg: zbus::Result<Message>, files: Option<Handover>) {
        let sent = msg.and_then(|m| {
            let conn = {
                let mut s = self.shared.lock().unwrap();
                let conn = s.conn.clone().ok_or(zbus::Error::Unsupported)?;
                s.calls.insert(m.primary_header().serial_num(), Pending { tag, files });
                conn
            };
            zbus::block_on(conn.send(&m)).inspect_err(|_| {
                self.shared.lock().unwrap().calls.remove(&m.primary_header().serial_num());
            })
        });
        if let Err(e) = sent {
            let why = if matches!(e, zbus::Error::Unsupported) { "The AWDL service isn’t running".into() } else { e.to_string() };
            self.to.send(Msg::Reply { tag, result: Err(why) });
        }
    }
}

impl Service for Bus {
    fn call(&self, tag: u64, method: &'static str, a: &Value) {
        let word = |i: usize| a[i].as_str().unwrap_or("");
        let yes = |i: usize| a[i].as_bool().unwrap_or(false);
        // Looking for devices begins by itself: no reason to ask for a password
        let m = method_call(method, method != "Browse");
        let msg = match method {
            "SetEnabled" | "Browse" => m.build(&(yes(0),)),
            "SetReceiveMode" => m.build(&(word(0), a[1].as_i64().unwrap_or(0) as i32)),
            "SetName" | "UntrustDevice" | "Cancel" => m.build(&(word(0),)),
            "SetContacts" => {
                let list: Vec<&str> = a[0].as_array().map_or(vec![], |l| l.iter().filter_map(Value::as_str).collect());
                m.build(&(list,))
            }
            "Answer" => m.build(&(word(0), yes(1))),
            "AnswerAndTrust" => m.build(&(word(0), yes(1), yes(2))),
            "SendText" => m.build(&(word(0), word(1), word(2))),
            _ => m.build(&()),
        };
        self.post(tag, msg, None);
    }

    fn send_files(&self, tag: u64, peer: &str, paths: Vec<PathBuf>) {
        match Handover::start(paths) {
            Ok((files, theirs)) => {
                let msg = method_call("SendFiles", true).build(&(peer, zbus::Fd::from(theirs)));
                self.post(tag, msg, Some(files));
            }
            Err(e) => {
                self.to.send(Msg::Reply { tag, result: Err(e.to_string()) });
            }
        }
    }
}

/// `ask`: polkit may ask the user for a password
fn method_call<'a>(method: &'a str, ask: bool) -> zbus::message::Builder<'a> {
    let flags = if ask { Flags::ALLOW_INTERACTIVE_AUTH } else { Flags::empty() };
    Message::method_call(PATH, method).destination(NAME).interface(NAME).with_flags(flags)
}

/// In a while ask whether we may use the service now: the session may have become the active one
fn try_later(conn: &Connection, shared: &Arc<Mutex<Shared>>, to: &To) {
    let (conn, shared, to) = (conn.clone(), shared.clone(), to.clone());
    crate::run::thread("awdl-later", move || {
        if to.wait(Duration::from_secs(10)) {
            return;
        }
        // Whoever stopped the service does not want it started by this
        if let Ok(m) = method_call("GetTrusted", false).with_flags(Flags::NO_AUTO_START).build(&()) {
            shared.lock().unwrap().calls.insert(m.primary_header().serial_num(), Pending { tag: MAY_WE, files: None });
            let _ = zbus::block_on(conn.send(&m));
        }
    });
}

fn bus_call<'a>(method: &'a str) -> zbus::message::Builder<'a> {
    Message::method_call("/org/freedesktop/DBus", method).destination(DBUS).interface(DBUS)
}

async fn next(stream: &mut MessageStream) -> Option<zbus::Result<Message>> {
    std::future::poll_fn(|cx| futures_core::Stream::poll_next(std::pin::Pin::new(&mut *stream), cx)).await
}

async fn listen(session: bool, may_ask: bool, shared: &Arc<Mutex<Shared>>, to: &To) -> zbus::Result<()> {
    let conn = if session { Connection::session().await? } else { Connection::system().await? };
    let mut stream = MessageStream::from(&conn);
    for rule in [
        format!("type='signal',sender='{NAME}',path='{PATH}',interface='{NAME}'"),
        format!("type='signal',sender='{DBUS}',interface='{DBUS}',member='NameOwnerChanged',arg0='{NAME}'"),
    ] {
        conn.send(&bus_call("AddMatch").build(&(rule,))?).await?;
    }
    shared.lock().unwrap().conn = Some(conn.clone());

    // What the six calls say, and the signals that came in the meantime
    let mut asked: HashMap<NonZeroU32, &str> = HashMap::new();
    let mut all = json!({});
    let mut held: Option<Vec<Msg>> = None;
    let mut turned_away = false;
    let mut later = false; // try_later is on its way: one is enough, however often the service starts again
    let ask = async |asked: &mut HashMap<NonZeroU32, &str>| -> zbus::Result<()> {
        asked.clear();
        for (key, method) in ALL {
            // One password question at most: they are answered in this order, and a no is not kept
            let m = method_call(method, may_ask && key == "trusted").build(&())?;
            asked.insert(m.primary_header().serial_num(), key);
            conn.send(&m).await?;
        }
        Ok(())
    };
    ask(&mut asked).await?;
    held.replace(vec![]);

    while let Some(msg) = next(&mut stream).await {
        let msg = msg?;
        let head = msg.header();
        match head.message_type() {
            Type::MethodReturn | Type::Error => {
                let Some(serial) = head.reply_serial() else { continue };
                let failed = (head.message_type() == Type::Error).then(|| {
                    (head.error_name().map_or(String::new(), |n| n.to_string()), arguments(&msg))
                });
                if let Some(key) = asked.remove(&serial) {
                    match failed {
                        Some((name, _)) if key != "state" && name.ends_with(".UnknownMethod") => all[key] = json!([]), // an older service
                        Some((name, args)) => {
                            asked.clear();
                            held = None;
                            let why = why_down(&name, &args);
                            if !to.send(if name.ends_with(".NotAuthorized") { Msg::NotAllowed(why) } else { Msg::Down(why) }) {
                                return Ok(());
                            }
                            if key != "state" {
                                turned_away = true;
                                if !std::mem::replace(&mut later, true) {
                                    try_later(&conn, shared, to);
                                }
                            }
                        }
                        None => {
                            all[key] = arguments(&msg).into_iter().next().unwrap_or_default();
                            // It says its state to anybody, at once; from here on it is polkit that may take its time
                            if key == "state" && may_ask {
                                to.send(Msg::Asking);
                            }
                        }
                    }
                    if asked.is_empty() && let Some(signals) = held.take() {
                        to.send(Msg::Up(std::mem::replace(&mut all, json!({}))));
                        signals.into_iter().for_each(|m| { to.send(m); });
                    }
                    continue;
                }
                let Some(call) = shared.lock().unwrap().calls.remove(&serial) else { continue };
                if call.tag == MAY_WE {
                    later = false;
                }
                if turned_away {
                    if failed.is_none() {
                        turned_away = false;
                        held = Some(vec![]);
                        ask(&mut asked).await?;
                    } else if call.tag == MAY_WE {
                        later = true;
                        try_later(&conn, shared, to);
                    }
                }
                if call.tag == MAY_WE {
                    continue;
                }
                let result = match failed {
                    None => Ok(arguments(&msg).into_iter().next().unwrap_or_default()),
                    Some((_, args)) => {
                        // The side that opens the files knows better which one it was
                        let ours = call.files.and_then(Handover::problem);
                        Err(ours.unwrap_or_else(|| args.first().and_then(Value::as_str).unwrap_or("").to_string()))
                    }
                };
                if !to.send(Msg::Reply { tag: call.tag, result }) {
                    return Ok(());
                }
            }
            Type::Signal => {
                let name = head.member().map_or(String::new(), |m| m.to_string());
                let args = arguments(&msg);
                if head.interface().is_some_and(|i| i.as_str() == DBUS) {
                    if name == "NameOwnerChanged" && args.first().and_then(Value::as_str) == Some(NAME) {
                        turned_away = false;
                        if args.get(2).and_then(Value::as_str) == Some("") {
                            held = None;
                            asked.clear();
                            to.send(Msg::Down("It stopped. It starts again by itself, or see: systemctl status aurora-awdld".into()));
                        } else {
                            held = Some(vec![]);
                            ask(&mut asked).await?;
                        }
                    }
                    continue;
                }
                let m = Msg::Signal { name, args };
                match &mut held {
                    Some(list) => list.push(m),
                    None if turned_away => {}
                    None => {
                        if !to.send(m) {
                            return Ok(());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn why_down(name: &str, args: &[Value]) -> String {
    if name.ends_with(".ServiceUnknown") || name.ends_with(".NameHasNoOwner") {
        return "aurora-awdl’s service isn’t installed, or not running: systemctl status aurora-awdld".into();
    }
    crate::text::error(args.first().and_then(Value::as_str).unwrap_or(name))
}

pub fn arguments(msg: &Message) -> Vec<Value> {
    let body = msg.body();
    if body.is_empty() {
        return vec![];
    }
    body.deserialize::<Structure>().map_or(vec![], |s| s.fields().iter().map(to_json).collect())
}

/// Bytes become base64: they are pictures
pub fn to_json(v: &Variant) -> Value {
    match v {
        Variant::U8(x) => (*x).into(),
        Variant::Bool(x) => (*x).into(),
        Variant::I16(x) => (*x).into(),
        Variant::U16(x) => (*x).into(),
        Variant::I32(x) => (*x).into(),
        Variant::U32(x) => (*x).into(),
        Variant::I64(x) => (*x).into(),
        Variant::U64(x) => (*x).into(),
        Variant::F64(x) => (*x).into(),
        Variant::Str(x) => x.as_str().into(),
        Variant::Signature(x) => x.to_string().into(),
        Variant::ObjectPath(x) => x.as_str().into(),
        Variant::Variant(x) => to_json(x),
        Variant::Array(x) if x.element_signature() == "y" => {
            base64(&x.inner().iter().filter_map(|b| if let Variant::U8(b) = b { Some(*b) } else { None }).collect::<Vec<_>>()).into()
        }
        Variant::Array(x) => x.inner().iter().map(to_json).collect(),
        Variant::Dict(x) => Value::Object(x.iter().map(|(k, v)| {
            let k = to_json(k);
            (k.as_str().map_or_else(|| k.to_string(), String::from), to_json(v))
        }).collect()),
        Variant::Structure(x) => x.fields().iter().map(to_json).collect(),
        Variant::Fd(_) => Value::Null,
    }
}

pub fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { LETTERS[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64() {
        for (raw, want) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(super::base64(raw.as_bytes()), want);
        }
    }
}
