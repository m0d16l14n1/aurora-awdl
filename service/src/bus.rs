// SPDX-License-Identifier: GPL-2.0-only
//! The service on Linux: org.aurora.Awdl1 on the system bus.
//!
//! Every call but GetState needs the polkit action org.aurora.awdl.use, which a user at this computer has.
//!
//! One thread reads the bus. Each program that calls has one of its own, so its calls are done in the order they
//! came, and a polkit that waits for a password holds up nobody else. All that we say goes through one queue: a
//! program never gets something old after something new.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};

use serde_json::Value;
use zbus::message::{Flags, Message, Type};
use zbus::wire::StructureBuilder;
use zbus::{Connection, MessageStream, Structure, Variant, block_on};

use crate::archive::Bundle;
use crate::engine::Tell;
use crate::outbox::{self, clean_part};
use crate::service::Service;
use crate::user::User;
use crate::util::unbase64;
use crate::{Error, Result};

const NAME: &str = "org.aurora.Awdl1";
const PATH: &str = "/org/aurora/Awdl1";
const ACTION: &str = "org.aurora.awdl.use";
const DBUS: &str = "org.freedesktop.DBus";
/// Programs that may call us at the same time. The bus has a limit for each user, but not for all.
const MAX_CLIENTS: usize = 256;

/// Name, arguments with their types, and the type of the answer
const METHODS: &[(&str, &[(&str, &str)], &str)] = &[
    ("GetState", &[], "a{sv}"),
    ("SetEnabled", &[("on", "b")], ""),
    ("SetReceiving", &[("seconds", "i")], ""),
    ("SetReceiveMode", &[("mode", "s"), ("seconds", "i")], ""),
    ("SetName", &[("name", "s")], "s"),
    ("Browse", &[("on", "b")], ""),
    ("GetPeers", &[], "aa{sv}"),
    ("GetOffers", &[], "aa{sv}"),
    ("Answer", &[("offer", "s"), ("accept", "b")], "b"),
    ("AnswerAndTrust", &[("offer", "s"), ("accept", "b"), ("trust", "b")], "b"),
    ("GetTrusted", &[], "aa{sv}"),
    ("TrustDevice", &[("name", "s"), ("model", "s"), ("sender_id", "s"), ("auto_accept", "b")], "a{sv}"),
    ("UntrustDevice", &[("id", "s")], "b"),
    ("GetContacts", &[], "as"),
    ("SetContacts", &[("contacts", "as")], "as"),
    ("Send", &[("peer", "s"), ("names", "as"), ("files", "ah")], "s"),
    ("SendFiles", &[("peer", "s"), ("channel", "h")], "s"),
    ("SendText", &[("peer", "s"), ("text", "s"), ("title", "s")], "s"),
    ("Cancel", &[("transfer", "s")], "b"),
    ("GetTransfers", &[], "aa{sv}"),
    ("ClearFinished", &[], ""),
];

const SIGNALS: &[(&str, &[(&str, &str)])] = &[
    ("StateChanged", &[("state", "a{sv}")]),
    ("PeersChanged", &[("peers", "aa{sv}")]),
    ("OfferAdded", &[("offer", "a{sv}")]),
    ("OfferClosed", &[("offer", "s"), ("outcome", "s")]),
    ("RequestRefused", &[("sender", "s"), ("kind", "s")]),
    ("TransferChanged", &[("transfer", "a{sv}")]),
    ("TransfersCleared", &[]),
    ("TrustedChanged", &[("devices", "aa{sv}")]),
    ("HandoffReceived", &[("item", "a{sv}")]),
    ("CopyNearby", &[]),
];

fn io_error(e: zbus::Error) -> Error {
    Error::bad(e.to_string())
}

/// A connection to the bus that is not known by our name yet
pub struct Bus {
    conn: Connection,
    out: Sender<Message>,
    queue: Receiver<Message>,
}

struct Desk {
    conn: Connection,
    out: Sender<Message>,
    service: Arc<Service>,
    polkit: bool,
    /// They need no polkit
    allowed: Vec<u32>,
}

impl Bus {
    pub fn connect(session: bool) -> Result<Bus> {
        let conn = block_on(async { if session { Connection::session().await } else { Connection::system().await } });
        let (out, queue) = channel();
        Ok(Bus { conn: conn.map_err(io_error)?, out, queue })
    }

    /// What passes on the engine's signals
    pub fn tell(&self) -> Tell {
        let out = self.out.clone();
        Box::new(move |signal, args| {
            let types = SIGNALS.iter().find(|s| s.0 == signal).map_or(&[][..], |s| s.1);
            let new = Message::signal(PATH, NAME, signal);
            let msg = match body(types.iter().map(|t| t.1).zip(&args)) {
                Some(body) => new.build(&body),
                None => new.build(&()),
            };
            match msg {
                Ok(msg) => drop(out.send(msg)),
                Err(e) => log::error!("{signal}: {e}"),
            }
        })
    }

    /// Take calls, and then our name. `lost` is called when the bus goes away.
    pub fn serve(self, service: Arc<Service>, polkit: bool, allowed: Vec<u32>, lost: impl FnOnce() + Send + 'static) -> Result<()> {
        let Bus { conn, out, queue } = self;
        let desk = Arc::new(Desk { conn: conn.clone(), out, service: service.clone(), polkit, allowed });
        let stream = MessageStream::from(&conn);
        let writer = conn.clone();
        thread("awdl-tell", move || {
            for msg in queue {
                if let Err(e) = block_on(writer.send(&msg)) {
                    log::debug!("The bus did not take a message: {e}");
                }
            }
        })?;
        thread("awdl-bus", move || {
            block_on(desk.read(stream));
            lost();
        })?;
        let rule = format!("type='signal',sender='{DBUS}',interface='{DBUS}',member='NameOwnerChanged'");
        block_on(conn.call_method(Some(DBUS), "/org/freedesktop/DBus", Some(DBUS), "AddMatch", &(rule,))).map_err(io_error)?;
        const DO_NOT_QUEUE: u32 = 4;
        let got = block_on(conn.call_method(Some(DBUS), "/org/freedesktop/DBus", Some(DBUS), "RequestName", &(NAME, DO_NOT_QUEUE)))
            .and_then(|m| m.body().deserialize::<u32>()).map_err(io_error)?;
        if got != 1 {
            return Err(Error::bad(format!("{NAME} is running already")));
        }
        log::info!("On the bus as {NAME}");
        thread("awdl-awake", move || service.stay_awake(|| stay_awake(&conn)))
    }
}

fn thread(name: &str, job: impl FnOnce() + Send + 'static) -> Result<()> {
    std::thread::Builder::new().name(name.into()).spawn(job)?;
    Ok(())
}

/// logind's word that the computer does not fall asleep by itself until the descriptor is closed. "idle", not
/// "sleep": closing the lid or choosing Sleep must still do what it says.
fn stay_awake(conn: &Connection) -> Option<OwnedFd> {
    let ask = ("idle", "AWDL", "Files are being sent or received", "block");
    let to = "org.freedesktop.login1";
    let reply = block_on(conn.call_method(Some(to), "/org/freedesktop/login1", Some("org.freedesktop.login1.Manager"), "Inhibit", &ask));
    match reply.and_then(|m| m.body().deserialize::<zbus::OwnedFd>()) {
        Ok(fd) => Some(fd.into()),
        Err(e) => {
            log::debug!("Nobody keeps the computer awake: {e}");
            None
        }
    }
}

async fn next(stream: &mut MessageStream) -> Option<zbus::Result<Message>> {
    std::future::poll_fn(|cx| futures_core::Stream::poll_next(Pin::new(&mut *stream), cx)).await
}

impl Desk {
    /// Until the bus goes away
    async fn read(self: Arc<Self>, mut stream: MessageStream) {
        let mut clients: HashMap<String, Sender<Message>> = HashMap::new();
        while let Some(msg) = next(&mut stream).await {
            let msg = match msg {
                Ok(msg) => msg,
                Err(e) => {
                    log::error!("The bus: {e}");
                    return;
                }
            };
            let head = msg.header();
            match head.message_type() {
                Type::Signal if head.member().is_some_and(|m| m.as_str() == "NameOwnerChanged") => {
                    if let Ok((name, _, "")) = msg.body().deserialize::<(&str, &str, &str)>() {
                        clients.remove(name); // its thread does what it asked for, and ends
                    }
                }
                Type::MethodCall => self.take(&msg, &mut clients),
                _ => {}
            }
        }
    }

    fn take(self: &Arc<Self>, msg: &Message, clients: &mut HashMap<String, Sender<Message>>) {
        let head = msg.header();
        let word = |w: Option<&str>| w.unwrap_or_default().to_string();
        let (path, interface) = (word(head.path().map(|p| p.as_str())), word(head.interface().map(|i| i.as_str())));
        let (method, sender) = (word(head.member().map(|m| m.as_str())), word(head.sender().map(|s| s.as_str())));
        match (&*interface, &*method) {
            ("org.freedesktop.DBus.Introspectable", "Introspect") => {
                return match introspect(&path) {
                    Some(xml) => self.reply(msg, "s", &xml.into()),
                    None => self.fail(msg, "org.freedesktop.DBus.Error.UnknownObject", &path),
                };
            }
            ("org.freedesktop.DBus.Peer", "Ping") => return self.reply(msg, "", &Value::Null),
            ("org.freedesktop.DBus.Properties", "GetAll") => return self.reply(msg, "a{sv}", &Value::Null), // we have none
            _ => {}
        }
        let known = METHODS.iter().find(|m| m.0 == method).filter(|_| path == PATH && matches!(&*interface, NAME | ""));
        let Some((_, args, _)) = known else {
            return self.fail(msg, "org.freedesktop.DBus.Error.UnknownMethod", &format!("{path} has no {method}"));
        };
        let want: String = args.iter().map(|a| a.1).collect();
        let is = head.signature().to_string_no_parens();
        if is != want {
            return self.fail(msg, "org.freedesktop.DBus.Error.InvalidArgs", &format!("{method} takes ({want}), not ({is})"));
        }
        if method == "GetState" {
            return self.service.call(None, &method, &[], |answer| self.answer(msg, answer));
        }
        if !clients.contains_key(&sender) {
            if clients.len() >= MAX_CLIENTS {
                return self.fail(msg, "org.freedesktop.DBus.Error.LimitsExceeded", "Too many programs use AWDL");
            }
            let (calls, desk, name) = (channel(), self.clone(), sender.clone());
            if let Err(e) = thread("awdl-client", move || desk.serve(&name, calls.1)) {
                return self.fail(msg, "org.freedesktop.DBus.Error.LimitsExceeded", &e.to_string());
            }
            clients.insert(sender.clone(), calls.0);
        }
        let _ = clients[&sender].send(msg.clone());
    }

    /// The calls of one program, until it leaves the bus
    fn serve(self: Arc<Self>, sender: &str, calls: Receiver<Message>) {
        let mut allowed = None;
        let mut looking = Vec::new(); // for as long as it is there
        for msg in calls {
            let head = msg.header();
            if allowed.is_none() {
                // Only a yes is kept: a session may become the active one, or somebody types the password
                match self.may(sender, head.primary().flags().contains(Flags::ALLOW_INTERACTIVE_AUTH)) {
                    Ok(uid) => allowed = uid,
                    Err(e) => {
                        log::warn!("May {sender} use AWDL? {e}");
                        self.answer(&msg, Err(io_error(e)));
                        continue;
                    }
                }
            }
            let Some(uid) = allowed else {
                self.fail(&msg, &format!("{NAME}.Error.NotAuthorized"), "Not allowed to use AWDL from this session");
                continue;
            };
            let method = head.member().map_or("", |m| m.as_str());
            let args = arguments(&msg);
            match method {
                "Browse" => {
                    if args.first() == Some(&Value::Bool(true)) {
                        looking.push(self.service.browse());
                    } else if let Some(last) = looking.pop() {
                        last.stop();
                    }
                    self.answer(&msg, Ok(Value::Null));
                }
                "Send" | "SendFiles" => {
                    // They may be many, and it may want something else meanwhile
                    let (desk, call) = (self.clone(), msg.clone());
                    if let Err(e) = thread("awdl-files", move || desk.answer(&call, desk.send(&call))) {
                        self.answer(&msg, Err(e));
                    }
                }
                _ => self.service.call(User::new(uid).as_ref(), method, &args, |answer| self.answer(&msg, answer)),
            }
        }
    }

    /// The user it belongs to, if that one may use AWDL. `ask`: polkit may want a password for it.
    fn may(&self, sender: &str, ask: bool) -> zbus::Result<Option<u32>> {
        let reply = block_on(self.conn.call_method(Some(DBUS), "/org/freedesktop/DBus", Some(DBUS), "GetConnectionUnixUser", &(sender,)))?;
        let uid: u32 = reply.body().deserialize()?;
        let own = uid == 0 || self.allowed.contains(&uid);
        if own || !self.polkit {
            return Ok(own.then_some(uid));
        }
        const MAY_ASK_THE_USER: u32 = 1;
        let subject = ("system-bus-name", BTreeMap::from([("name", Variant::from(sender))]));
        let ask = (subject, ACTION, BTreeMap::<&str, &str>::new(), if ask { MAY_ASK_THE_USER } else { 0 }, "");
        let to = "org.freedesktop.PolicyKit1";
        let reply = block_on(self.conn.call_method(
            Some(to), "/org/freedesktop/PolicyKit1/Authority", Some("org.freedesktop.PolicyKit1.Authority"), "CheckAuthorization", &ask,
        ))?;
        let (yes, _, _): (bool, bool, HashMap<String, String>) = reply.body().deserialize()?;
        Ok(yes.then_some(uid))
    }

    /// The files come as open descriptors: a few in the call itself, or any number over a channel
    fn send(&self, msg: &Message) -> Result<Value> {
        let body = msg.body();
        let (to, files) = if msg.header().member().is_some_and(|m| m.as_str() == "SendFiles") {
            let (to, channel): (String, zbus::OwnedFd) = body.deserialize().map_err(io_error)?;
            (to, outbox::receive(&channel.into())?)
        } else {
            let (to, names, fds): (String, Vec<String>, Vec<zbus::OwnedFd>) = body.deserialize().map_err(io_error)?;
            if names.len() != fds.len() {
                return Err(Error::bad("One open file per name is needed"));
            }
            let mut files = Bundle::default();
            for (name, fd) in names.iter().zip(fds) {
                let name = files.free_name(&clean_part(name), false);
                files.add_file(&name, File::from(OwnedFd::from(fd)))?;
            }
            (to, files)
        };
        self.service.send(&to, files)
    }

    fn answer(&self, msg: &Message, answer: Result<Value>) {
        let head = msg.header();
        let method = head.member().map_or("", |m| m.as_str());
        match answer {
            Ok(v) => self.reply(msg, METHODS.iter().find(|m| m.0 == method).map_or("", |m| m.2), &v),
            Err(e) => {
                log::warn!("{method} failed: {e}");
                self.fail(msg, &format!("{NAME}.Error.{}", if method == "SetName" { "InvalidName" } else { "Failed" }), &e.to_string());
            }
        }
    }

    fn reply(&self, msg: &Message, kind: &str, v: &Value) {
        let new = Message::method_return(&msg.header());
        self.say(msg, if kind.is_empty() { new.build(&()) } else { body([(kind, v)]).map_or_else(|| Err(zbus::Error::Unsupported), |b| new.build(&b)) });
    }

    fn fail(&self, msg: &Message, name: &str, why: &str) {
        self.say(msg, Message::error(&msg.header(), name).build(&(why,)));
    }

    fn say(&self, to: &Message, answer: zbus::Result<Message>) {
        match answer {
            _ if to.header().primary().flags().contains(Flags::NO_REPLY_EXPECTED) => {}
            Ok(msg) => drop(self.out.send(msg)),
            Err(e) => log::error!("No answer: {e}"),
        }
    }
}

fn introspect(path: &str) -> Option<String> {
    let mut xml = String::from("<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\"\n \
                                \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n<node>\n");
    if path != PATH {
        let below = if path == "/" { &PATH[1..] } else { PATH.strip_prefix(path)?.strip_prefix('/')? };
        return Some(format!("{xml}  <node name=\"{}\"/>\n</node>\n", below.split('/').next()?));
    }
    xml += &format!("  <interface name=\"{NAME}\">\n");
    let arg = |name: &str, kind: &str, way: &str| format!("      <arg{name} type=\"{kind}\"{way}/>\n");
    for (method, args, answer) in METHODS {
        xml += &format!("    <method name=\"{method}\">\n");
        args.iter().for_each(|(name, kind)| xml += &arg(&format!(" name=\"{name}\""), kind, " direction=\"in\""));
        if !answer.is_empty() {
            xml += &arg("", answer, " direction=\"out\"");
        }
        xml += "    </method>\n";
    }
    for (signal, args) in SIGNALS {
        xml += &format!("    <signal name=\"{signal}\">\n");
        args.iter().for_each(|(name, kind)| xml += &arg(&format!(" name=\"{name}\""), kind, ""));
        xml += "    </signal>\n";
    }
    Some(xml + "  </interface>\n</node>\n")
}

// --------------------------------------------------------------------------------------------- JSON and D-Bus

type Dict = BTreeMap<String, Variant<'static>>;

/// What a call brought, without its descriptors
fn arguments(msg: &Message) -> Vec<Value> {
    fn json(v: &Variant) -> Value {
        match v {
            Variant::Bool(x) => (*x).into(),
            Variant::I32(x) => (*x).into(),
            Variant::Str(x) => x.as_str().into(),
            Variant::Array(x) => x.inner().iter().map(json).collect(),
            _ => Value::Null,
        }
    }
    let body = msg.body();
    if body.is_empty() {
        return Vec::new();
    }
    body.deserialize::<Structure>().map_or_else(|_| Vec::new(), |s| s.fields().iter().map(json).collect())
}

/// None if there is nothing to say
fn body<'a>(args: impl IntoIterator<Item = (&'a str, &'a Value)>) -> Option<Structure<'static>> {
    args.into_iter().fold(StructureBuilder::new(), |b, (kind, v)| b.append_field(typed(kind, v))).build().ok()
}

fn typed(kind: &str, v: &Value) -> Variant<'static> {
    match kind {
        "b" => (*v == true).into(),
        "as" => texts(v).into(),
        "a{sv}" => dict(v).into(),
        "aa{sv}" => dicts(v).into(),
        _ => v.as_str().unwrap_or_default().to_string().into(),
    }
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|t| t.as_str().map(String::from)).collect()
}

fn dicts(v: &Value) -> Vec<Dict> {
    v.as_array().into_iter().flatten().map(dict).collect()
}

/// a{sv}: b, x, s, as, aa{sv}, and ay for the picture of a request, which is base64 in JSON
fn dict(v: &Value) -> Dict {
    v.as_object().into_iter().flatten().filter_map(|(key, v)| {
        let v = match v {
            Value::Null => return None,
            Value::Bool(b) => (*b).into(),
            Value::Number(n) => n.as_i64().unwrap_or(i64::MAX).into(),
            Value::String(t) if key == "icon" => unbase64(t).unwrap_or_default().into(),
            Value::String(t) => t.clone().into(),
            Value::Array(a) if a.first().is_some_and(Value::is_object) => dicts(v).into(),
            Value::Array(_) => texts(v).into(),
            Value::Object(_) => dict(v).into(),
        };
        Some((key.clone(), v))
    }).collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn what_goes_out() {
        let offer = json!({"id": "o1", "total": 1u64 << 40, "trusted": true, "icon": "AAEC", "none": null, "paths": [],
                           "files": [{"name": "Фото 1.jpg", "is_dir": false}], "names": ["a", "b"]});
        let msg = Message::signal(PATH, NAME, "OfferAdded").build(&body([("a{sv}", &offer)]).unwrap()).unwrap();
        assert_eq!(msg.header().signature().to_string_no_parens(), "a{sv}");
        let all: HashMap<String, zbus::OwnedVariant> = msg.body().deserialize().unwrap();
        let kind = |key: &str| all[key].value_signature().to_string();
        assert_eq!(["id", "total", "trusted", "icon", "paths", "files", "names"].map(kind), ["s", "x", "b", "ay", "as", "aa{sv}", "as"]);
        assert!(!all.contains_key("none"));

        for (kind, v) in [("aa{sv}", json!([])), ("aa{sv}", json!([{"a": 1}])), ("as", json!([])), ("as", json!(["x"])), ("b", json!(true)), ("s", json!("t1"))] {
            let msg = Message::signal(PATH, NAME, "X").build(&body([(kind, &v)]).unwrap()).unwrap();
            assert_eq!(msg.header().signature().to_string_no_parens(), kind);
        }
        assert!(body([]).is_none());
    }

    #[test]
    fn what_comes_in() {
        let call = Message::method_call(PATH, "X").build(&("a", true, -1, vec!["x", "y"])).unwrap();
        assert_eq!(arguments(&call), [json!("a"), json!(true), json!(-1), json!(["x", "y"])]);
        assert_eq!(arguments(&Message::method_call(PATH, "X").build(&("one",)).unwrap()), [json!("one")]);
        assert_eq!(arguments(&Message::method_call(PATH, "X").build(&()).unwrap()), [Value::Null; 0]);
    }

    #[test]
    fn what_we_are() {
        assert!(introspect("/").unwrap().contains("<node name=\"org\"/>"));
        assert!(introspect("/org/aurora").unwrap().contains("<node name=\"Awdl1\"/>"));
        assert!(introspect("/org/aur").is_none() && introspect("/org/aurora/Awdl1/x").is_none());
        let all = introspect(PATH).unwrap();
        for (name, args, answer) in METHODS {
            assert!(all.contains(&format!("<method name=\"{name}\">")));
            assert!(args.iter().all(|a| ["s", "b", "i", "h", "as", "ah"].contains(&a.1)));
            assert!(["", "s", "b", "as", "a{sv}", "aa{sv}"].contains(answer));
        }
    }
}
