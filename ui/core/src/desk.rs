// SPDX-License-Identifier: GPL-2.0-only
//! The Linux desktop around the program, over the session bus: notifications with buttons, and the
//! icon in the panel (a StatusNotifierItem with a com.canonical.dbusmenu menu), which Plasma,
//! Waybar, Cinnamon, XFCE, MATE, LXQt, COSMIC and GNOME with AppIndicators show.

use crate::app::{Effect, Msg};
use crate::bus::arguments;
use crate::run::{To, thread};
use serde_json::Value;
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zbus::message::{Message, Type};
use zbus::{Connection, MessageStream, Variant};

const NOTIFY: &str = "org.freedesktop.Notifications";
const NOTIFY_PATH: &str = "/org/freedesktop/Notifications";
const WATCHER: &str = "org.kde.StatusNotifierWatcher";
const ITEM: &str = "org.kde.StatusNotifierItem";
const ITEM_PATH: &str = "/StatusNotifierItem";
const MENU: &str = "com.canonical.dbusmenu";
const MENU_PATH: &str = "/MenuBar";
const PROPS: &str = "org.freedesktop.DBus.Properties";
const DBUS: &str = "org.freedesktop.DBus";

type Props<'a> = HashMap<&'static str, Variant<'a>>;
type Pixmap = (i32, i32, Vec<u8>);

#[derive(Default)]
struct Shared {
    conn: Option<Connection>,
    /// Notifications that are being shown: ours by key, the desktop's by number
    asked: HashMap<NonZeroU32, String>,
    shown: HashMap<u32, String>,
    withdrawn: Vec<String>,
    /// For when the session bus is there: a request may be waiting already as the program starts
    later: Vec<Effect>,
    /// Lets the window come to the front on Wayland; it comes just before the click it is for
    token: String,
    tray: Option<Tray>,
}

struct Tray {
    icon: String,
    tip: String,
    menu: Vec<Value>,
    /// The number of the first item. A new menu gets new numbers: a click on the menu as it was a
    /// moment ago does nothing then, instead of hitting what has moved there
    first: i32,
    revision: u32,
    token: String,
}

pub struct Desk(Arc<Mutex<Shared>>);

impl Desk {
    pub fn start(tray: bool, to: To) -> Desk {
        let mut s = Shared::default();
        if tray {
            s.tray = Some(Tray { icon: "off".into(), tip: String::new(), menu: vec![], first: 1, revision: 1, token: String::new() });
        }
        let shared = Arc::new(Mutex::new(s));
        let mine = shared.clone();
        thread("awdl-desk", move || loop {
            if let Err(e) = zbus::block_on(listen(&mine, &to)) {
                eprintln!("aurora-awdl: the session bus: {e}");
            }
            mine.lock().unwrap().conn = None;
            if to.wait(Duration::from_secs(10)) {
                return;
            }
        });
        Desk(shared)
    }

    pub fn show(&self, effect: Effect) {
        let mut s = self.0.lock().unwrap();
        let out = s.messages(effect);
        let conn = s.conn.clone();
        drop(s);
        if let Some(conn) = conn {
            for m in out.into_iter().flatten() {
                let _ = zbus::block_on(conn.send(&m));
            }
        }
    }
}

impl Shared {
    fn messages(&mut self, effect: Effect) -> Vec<zbus::Result<Message>> {
        let s = self;
        let mut out = vec![];
        if s.conn.is_none() && !matches!(effect, Effect::Tray(_)) {
            let (Effect::Notify { key, .. } | Effect::Unnotify(key)) = &effect else { return out };
            s.later.retain(|e| !matches!(e, Effect::Notify { key: k, .. } if k == key));
            if matches!(effect, Effect::Notify { .. }) && s.later.len() < 20 {
                s.later.push(effect);
            }
            return out;
        }
        match effect {
            Effect::Notify { key, title, body, actions, urgent } => {
                let old = s.shown.iter().find(|(_, k)| **k == key).map_or(0, |(n, _)| *n);
                s.withdrawn.retain(|k| *k != key);
                let mut buttons = vec!["default".to_string(), "Open AWDL".into()];
                buttons.extend(actions.into_iter().flat_map(|(a, l)| [a, l]));
                let hints = Props::from([
                    ("desktop-entry", Variant::from("org.aurora.Awdl")),
                    ("urgency", Variant::from(if urgent { 2u8 } else { 1u8 })),
                    ("category", Variant::from(if urgent { "transfer" } else { "transfer.complete" })),
                ]);
                let args = ("AWDL", old, "org.aurora.Awdl", crate::text::plain(&title), crate::text::body(&body), buttons, hints,
                            if urgent { 0i32 } else { -1 });
                let msg = Message::method_call(NOTIFY_PATH, "Notify").destination(NOTIFY).interface(NOTIFY).build(&args);
                if let Ok(m) = &msg {
                    s.asked.insert(m.primary_header().serial_num(), key);
                }
                out.push(msg);
            }
            Effect::Unnotify(key) => {
                match s.shown.iter().find(|(_, k)| **k == key).map(|(n, _)| *n) {
                    Some(number) => {
                        s.shown.remove(&number);
                        out.push(close(number));
                    }
                    None if s.asked.values().any(|k| *k == key) => s.withdrawn.push(key), // its number is still on the way
                    None => {}
                }
            }
            Effect::Tray(v) => {
                let Some(t) = &mut s.tray else { return out };
                let menu = v["menu"].as_array().cloned().unwrap_or_default();
                let (icon, tip) = (v["icon"].as_str().unwrap_or("off"), v["tip"].as_str().unwrap_or(""));
                if menu != t.menu {
                    t.first += t.menu.len() as i32;
                    t.menu = menu;
                    t.revision += 1;
                    out.push(Message::signal(MENU_PATH, MENU, "LayoutUpdated").build(&(t.revision, 0i32)));
                }
                if icon != t.icon || tip != t.tip {
                    (t.icon, t.tip) = (icon.into(), tip.into());
                    for signal in ["NewIcon", "NewAttentionIcon", "NewToolTip"] {
                        out.push(Message::signal(ITEM_PATH, ITEM, signal).build(&()));
                    }
                    out.push(Message::signal(ITEM_PATH, ITEM, "NewStatus").build(&(t.status(),)));
                }
            }
            _ => {}
        }
        out
    }
}

fn close(number: u32) -> zbus::Result<Message> {
    Message::method_call(NOTIFY_PATH, "CloseNotification").destination(NOTIFY).interface(NOTIFY).build(&(number,))
}

async fn listen(shared: &Mutex<Shared>, to: &To) -> zbus::Result<()> {
    let conn = Connection::session().await?;
    let mut stream = MessageStream::from(&conn);
    let bus = |method| Message::method_call("/org/freedesktop/DBus", method).destination(DBUS).interface(DBUS);
    conn.send(&bus("AddMatch").build(&(format!("type='signal',sender='{NOTIFY}',interface='{NOTIFY}'"),))?).await?;
    let (tray, late) = {
        let mut s = shared.lock().unwrap();
        s.conn = Some(conn.clone());
        s.asked.clear();
        s.shown.clear();
        let late: Vec<_> = std::mem::take(&mut s.later).into_iter().flat_map(|e| s.messages(e)).flatten().collect();
        (s.tray.is_some(), late)
    };
    for m in late {
        conn.send(&m).await?;
    }
    let me = conn.unique_name().map_or(String::new(), |n| n.to_string());
    let register = Message::method_call("/StatusNotifierWatcher", "RegisterStatusNotifierItem").destination(WATCHER)
        .interface(WATCHER).build(&(&me,))?;
    if tray {
        // Again whenever a panel (re)starts
        let rule = format!("type='signal',sender='{DBUS}',interface='{DBUS}',member='NameOwnerChanged',arg0='{WATCHER}'");
        conn.send(&bus("AddMatch").build(&(rule,))?).await?;
        conn.send(&register).await?;
    }
    while let Some(msg) = std::future::poll_fn(|cx| futures_core::Stream::poll_next(std::pin::Pin::new(&mut stream), cx)).await {
        let msg = msg?;
        let head = msg.header();
        let name = head.member().map_or("", |m| m.as_str());
        match head.message_type() {
            Type::MethodReturn | Type::Error => {
                let Some(serial) = head.reply_serial() else { continue };
                let gone = {
                    let mut s = shared.lock().unwrap();
                    let Some(key) = s.asked.remove(&serial) else { continue };
                    let number = arguments(&msg).first().and_then(Value::as_u64).unwrap_or(0) as u32;
                    if head.message_type() == Type::Error {
                        continue;
                    }
                    match s.withdrawn.iter().position(|k| *k == key) {
                        Some(i) => {
                            s.withdrawn.remove(i);
                            Some(number)
                        }
                        None => {
                            s.shown.insert(number, key);
                            None
                        }
                    }
                };
                if let Some(number) = gone {
                    conn.send(&close(number)?).await?;
                }
            }
            Type::Signal => {
                let args = arguments(&msg);
                let number = args.first().and_then(Value::as_u64).unwrap_or(0) as u32;
                let word = args.get(1).and_then(Value::as_str).unwrap_or("").to_string();
                let mut s = shared.lock().unwrap();
                match name {
                    "ActivationToken" if s.shown.contains_key(&number) => s.token = word,
                    "ActionInvoked" => {
                        if let Some(key) = s.shown.get(&number).cloned() {
                            let token = std::mem::take(&mut s.token);
                            let action = if word == "default" { String::new() } else { word };
                            to.send(Msg::Notice { key, action, token });
                        }
                    }
                    "NotificationClosed" => {
                        s.shown.remove(&number);
                    }
                    "NameOwnerChanged" if tray && args.get(2).and_then(Value::as_str).is_some_and(|new| !new.is_empty()) => {
                        drop(s);
                        let again = Message::method_call("/StatusNotifierWatcher", "RegisterStatusNotifierItem").destination(WATCHER)
                            .interface(WATCHER).build(&(&me,))?;
                        conn.send(&again).await?;
                    }
                    _ => {}
                }
            }
            Type::MethodCall if !tray => {}
            Type::MethodCall => {
                let answer = {
                    let mut s = shared.lock().unwrap();
                    let t = s.tray.as_mut().unwrap();
                    let path = head.path().map_or("", |p| p.as_str());
                    answer(t, path, head.interface().map_or("", |i| i.as_str()), name, &msg, to)
                };
                let reply = match answer {
                    Some(reply) => reply?,
                    None => Message::error(&head, "org.freedesktop.DBus.Error.UnknownMethod").build(&(format!("No method {name}"),))?,
                };
                conn.send(&reply).await?;
            }
        }
    }
    Ok(())
}

fn answer(t: &mut Tray, path: &str, iface: &str, name: &str, msg: &Message, to: &To) -> Option<zbus::Result<Message>> {
    let head = msg.header();
    let reply = Message::method_return(&head);
    let a = arguments(msg);
    let word = |i: usize| a.get(i).and_then(Value::as_str).unwrap_or("");
    let int = |i: usize| a.get(i).and_then(Value::as_i64).unwrap_or(0);
    if name == "Introspect" {
        return Some(reply.build(&(INTROSPECTION,)));
    }
    if iface == PROPS {
        let props = if path == ITEM_PATH { t.item() } else if path == MENU_PATH { t.menu() } else { return None };
        return match name {
            "GetAll" => Some(reply.build(&(props,))),
            "Get" => props.get(word(1)).map(|v| reply.build(&(v,))),
            _ => None,
        };
    }
    match (path, name) {
        (ITEM_PATH, "ProvideXdgActivationToken") => t.token = word(0).into(),
        (ITEM_PATH, "Activate") => {
            to.send(Msg::Tray(format!("activate:{}:{}:{}", int(0), int(1), std::mem::take(&mut t.token))));
        }
        (ITEM_PATH, "SecondaryActivate") => {
            to.send(Msg::Tray(format!("window:{}", std::mem::take(&mut t.token))));
        }
        (ITEM_PATH, "Scroll" | "ContextMenu") => {}
        (MENU_PATH, "GetLayout") => {
            let parent = int(0) as i32;
            let children: Vec<Variant> = if parent == 0 && int(1) != 0 {
                t.menu.iter().enumerate().filter_map(|(i, m)| Variant::new((t.first + i as i32, item_props(m), Vec::<Variant>::new())).try_into().ok()).collect()
            } else {
                vec![]
            };
            let props = if parent == 0 { Props::from([("children-display", Variant::from("submenu"))]) } else { t.item_at(parent).map(item_props)? };
            return Some(reply.build(&(t.revision, (parent, props, children))));
        }
        (MENU_PATH, "GetGroupProperties") => {
            let ids: Vec<i32> = a.first().and_then(Value::as_array).map_or(vec![], |l| l.iter().filter_map(|v| v.as_i64().map(|n| n as i32)).collect());
            let ids = if ids.is_empty() { (t.first..t.first + t.menu.len() as i32).collect() } else { ids };
            let out: Vec<(i32, Props)> = ids.into_iter().filter_map(|i| Some((i, item_props(t.item_at(i)?)))).collect();
            return Some(reply.build(&(out,)));
        }
        (MENU_PATH, "GetProperty") => {
            let props = item_props(t.item_at(int(0) as i32)?);
            return props.get(word(1)).map(|v| reply.build(&(v,)));
        }
        (MENU_PATH, "Event") => t.clicked(int(0) as i32, word(1), to),
        (MENU_PATH, "EventGroup") => {
            for e in a.first().and_then(Value::as_array).into_iter().flatten() {
                t.clicked(e[0].as_i64().unwrap_or(0) as i32, e[1].as_str().unwrap_or(""), to);
            }
            return Some(reply.build(&(Vec::<i32>::new(),)));
        }
        (MENU_PATH, "AboutToShow") => return Some(reply.build(&(false,))),
        (MENU_PATH, "AboutToShowGroup") => return Some(reply.build(&(Vec::<i32>::new(), Vec::<i32>::new()))),
        _ => return None,
    }
    Some(reply.build(&()))
}

fn item_props(m: &Value) -> Props<'static> {
    let id = m["id"].as_str().unwrap_or("");
    if id.is_empty() {
        return Props::from([("type", Variant::from("separator"))]);
    }
    // dbusmenu reads "_" as the mark of a shortcut letter
    let mut p = Props::from([("label", Variant::from(m["label"].as_str().unwrap_or("").replace('_', "__")))]);
    if m["enabled"] == false {
        p.insert("enabled", Variant::from(false));
    }
    if let Some(on) = m["check"].as_bool() {
        p.insert("toggle-type", Variant::from(if id.starts_with("mode") { "radio" } else { "checkmark" }));
        p.insert("toggle-state", Variant::from(on as i32));
    }
    p
}

impl Tray {
    fn status(&self) -> &'static str {
        if self.icon == "attention" { "NeedsAttention" } else { "Active" }
    }

    fn item_at(&self, id: i32) -> Option<&Value> {
        self.menu.get(usize::try_from(id - self.first).ok()?)
    }

    fn clicked(&self, id: i32, event: &str, to: &To) {
        if let (Some(m), "clicked") = (self.item_at(id), event) {
            to.send(Msg::Tray(m["id"].as_str().unwrap_or("").into()));
        }
    }

    fn item(&self) -> Props<'static> {
        let pictures = |icon: &str| Variant::from([22, 32, 48].map(|n| (n, n, draw(icon, n as usize))).to_vec() as Vec<Pixmap>);
        let none = || Variant::from(Vec::<Pixmap>::new());
        Props::from([
            ("Category", Variant::from("Communications")),
            ("Id", Variant::from("aurora-awdl")),
            ("Title", Variant::from("AWDL")),
            ("Status", Variant::from(self.status())),
            ("WindowId", Variant::from(0i32)),
            // Pictures only: most panels do not colour a symbolic icon, and it would be black on black
            ("IconName", Variant::from("")),
            ("IconPixmap", pictures(&self.icon)),
            ("AttentionIconName", Variant::from("")),
            ("AttentionIconPixmap", pictures("attention")),
            ("OverlayIconName", Variant::from("")),
            ("OverlayIconPixmap", none()),
            ("ToolTip", Variant::from((String::new(), Vec::<Pixmap>::new(), "AWDL".to_string(), self.tip.clone()))),
            ("ItemIsMenu", Variant::from(false)),
            ("Menu", Variant::from(zbus::ObjectPath::from_static_str_unchecked(MENU_PATH))),
        ])
    }

    fn menu(&self) -> Props<'static> {
        Props::from([
            ("Version", Variant::from(3u32)),
            ("TextDirection", Variant::from("ltr")),
            ("Status", Variant::from("normal")),
            ("IconThemePath", Variant::from(Vec::<String>::new())),
        ])
    }
}

/// The icon: two rings, for two devices near each other, and what they share filled in ("mark" in
/// ui/src/icons.cpp). Drawn, because a panel's background may be light or dark and the colour says
/// who can send: grey and empty nobody, green known devices, blue everyone.
pub fn draw(icon: &str, size: usize) -> Vec<u8> {
    let n = size as f32;
    let color = match icon {
        "everyone" | "busy" => [0x3b, 0x92, 0xf6],
        "known" => [0x1c, 0xb8, 0x82],
        _ => [0x8d, 0x98, 0xa8],
    };
    let (radius, thick) = (n * 0.267, n * 0.038);
    let mut out = Vec::with_capacity(size * size * 4);
    for y in 0..size {
        for x in 0..size {
            let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
            let edge = |d: f32| (0.5 - d).clamp(0.0, 1.0);
            // How far it is outside each ring's middle line
            let left = (px - n * 0.379).hypot(py - n * 0.621) - radius;
            let right = (px - n * 0.621).hypot(py - n * 0.379) - radius;
            let mut cover = edge(left.abs() - thick).max(edge(right.abs() - thick));
            if icon != "off" {
                cover = cover.max(edge(left.max(right)));
            }
            let mut rgb = color;
            let mut alpha = if icon == "off" { 0.55 } else { 1.0 };
            if icon == "attention" {
                let d = (px - n * 0.80).hypot(py - n * 0.80);
                cover *= 1.0 - edge(d - n * 0.24); // a gap around the badge
                let badge = edge(d - n * 0.17);
                if badge > 0.0 {
                    (rgb, cover, alpha) = ([0xf5, 0x9e, 0x0b], badge, 1.0);
                }
            }
            out.extend([(cover * alpha * 255.0).round() as u8, rgb[0], rgb[1], rgb[2]]); // ARGB, not premultiplied
        }
    }
    out
}

const INTROSPECTION: &str = r#"<node><interface name="org.kde.StatusNotifierItem"><method name="Activate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method><method name="SecondaryActivate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method><method name="ProvideXdgActivationToken"><arg type="s" direction="in"/></method><property name="Category" type="s" access="read"/><property name="Id" type="s" access="read"/><property name="Title" type="s" access="read"/><property name="Status" type="s" access="read"/><property name="IconName" type="s" access="read"/><property name="IconPixmap" type="a(iiay)" access="read"/><property name="AttentionIconPixmap" type="a(iiay)" access="read"/><property name="ToolTip" type="(sa(iiay)ss)" access="read"/><property name="ItemIsMenu" type="b" access="read"/><property name="Menu" type="o" access="read"/><signal name="NewIcon"/><signal name="NewAttentionIcon"/><signal name="NewToolTip"/><signal name="NewStatus"><arg type="s"/></signal></interface></node>"#;
