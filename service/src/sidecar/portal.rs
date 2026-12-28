// SPDX-License-Identifier: GPL-2.0-only
//! A second monitor from the desktop itself, through its portal: the user is asked, the desktop makes a
//! virtual monitor and hands out its picture over PipeWire, and takes the pointer of the other device.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::Duration;

use awdl_ui_core::bus::arguments;
use futures_core::Stream;
use serde_json::Value;
use zbus::connection::Builder;
use zbus::message::Flags;
use zbus::{Connection, Message, MessageStream, ObjectPath, Variant, block_on};

use super::input::{Input, Pointer, Touch, button};
use crate::util::{Event, token_hex};
use crate::{Error, Result};

const PORTAL: &str = "org.freedesktop.portal.Desktop";
const PATH: &str = "/org/freedesktop/portal/desktop";
const CAST: &str = "org.freedesktop.portal.ScreenCast";
const REMOTE: &str = "org.freedesktop.portal.RemoteDesktop";
/// What the portal calls a monitor that is not there
const VIRTUAL: u32 = 4;
const CURSOR_IN_PICTURE: u32 = 2;
const POINTER: u32 = 2;
/// For what the desktop answers without asking anybody
const QUICK: Duration = Duration::from_secs(10);

type Options<'a> = HashMap<&'a str, Variant<'a>>;

pub struct Portal {
    conn: Connection,
    session: ObjectPath<'static>,
    /// The picture in PipeWire
    pub node: u32,
    pub size: (u32, u32),
    /// The session is over, whoever ended it
    closed: Arc<Event>,
    let_go: AtomicBool,
}

/// What to ask for
pub struct Ask<'a> {
    /// The address of the bus, if it is not the usual one
    pub bus: Option<&'a str>,
    /// Also to move the pointer
    pub pointer: bool,
    /// The size of the monitor, if the desktop does not say
    pub size: (u32, u32),
    /// How long the user has for an answer
    pub patience: Duration,
}

/// What a request came to
enum Said {
    Yes(Value),
    No,
    /// The desktop could not do it, or nobody answered
    Nothing,
}

struct Desk {
    conn: Connection,
    /// Every answer: the request it is for, 0 for a yes and 1 for a no, and what comes with it
    answers: Receiver<(String, u64, Value)>,
    patience: Duration,
}

impl Desk {
    /// Ask for something, and wait for what the user or the desktop makes of it
    fn ask(&self, interface: &str, method: &str, session: Option<&ObjectPath>, options: Options) -> zbus::Result<Said> {
        let (conn, to) = (&self.conn, Some(PORTAL));
        let reply = block_on(async {
            match session {
                None => conn.call_method(to, PATH, Some(interface), method, &options).await,
                Some(session) if method == "Start" => conn.call_method(to, PATH, Some(interface), method, &(session, "", options)).await,
                Some(session) => conn.call_method(to, PATH, Some(interface), method, &(session, options)).await,
            }
        })?;
        let request = arguments(&reply).first().and_then(Value::as_str).unwrap_or_default().to_string();
        let end = std::time::Instant::now() + self.patience;
        while let Ok((of, code, result)) = self.answers.recv_timeout(end.saturating_duration_since(std::time::Instant::now())) {
            if of == request {
                log::debug!("{method}: {code} {result}");
                return Ok(match code { 0 => Said::Yes(result), 1 => Said::No, _ => Said::Nothing });
            }
        }
        log::info!("No answer from the desktop to {method}");
        Ok(Said::Nothing)
    }
}

impl Portal {
    /// Ask the user for a second monitor. An error: the answer was no. None: this desktop has no such thing.
    /// `on_close` is called once when the desktop ends it.
    pub fn open(ask: &Ask, on_close: impl Fn() + Send + 'static) -> Result<Option<Portal>> {
        let builder = ask.bus.map_or_else(Builder::session, Builder::address).method_timeout(QUICK);
        let none = |e: zbus::Error| {
            log::info!("No second monitor from the desktop: {e}");
            Ok(None)
        };
        let conn = match block_on(builder.build()) {
            Ok(conn) => conn,
            Err(e) => return none(e),
        };
        match kinds(&conn) {
            Ok(kinds) if kinds & VIRTUAL != 0 => {}
            Ok(kinds) => return none(zbus::Error::Failure(format!("its portal has only screens of kind {kinds}"))),
            Err(e) => return none(e),
        }
        let closed = Arc::new(Event::default());
        let begun = Self::begin(conn.clone(), ask, closed.clone(), on_close);
        if !matches!(begun, Ok(Some(_))) {
            // Or the thread that listens would go on with it
            closed.set();
            let _ = block_on(conn.close());
        }
        match begun {
            Ok(Some(portal)) => Ok(Some(portal)),
            Ok(None) => Err(Error::bad("Screen sharing was not allowed")),
            Err(e) => none(e),
        }
    }

    /// None: the user does not want it
    fn begin(conn: Connection, ask: &Ask, closed: Arc<Event>, on_close: impl Fn() + Send + 'static) -> zbus::Result<Option<Portal>> {
        let failed = |what: &str| zbus::Error::Failure(format!("{what} did not work"));
        let answers = channel();
        listen(&conn, closed.clone(), answers.0, on_close)?;
        let desk = Desk { conn: conn.clone(), answers: answers.1, patience: ask.patience };
        // Without a pointer it is not asked for either
        let main = if ask.pointer { REMOTE } else { CAST };
        let name = format!("aurora_{}", token_hex(8));
        let session = match desk.ask(main, "CreateSession", None, HashMap::from([("session_handle_token", Variant::from(name.as_str()))]))? {
            Said::Yes(result) => ObjectPath::try_from(result["session_handle"].as_str().unwrap_or_default().to_string())?,
            _ => return Err(failed("CreateSession")),
        };
        // From here on it is ended when this is dropped
        let mut portal = Portal { conn, session, node: 0, size: ask.size, closed, let_go: AtomicBool::new(false) };
        let screen = Options::from([("types", VIRTUAL.into()), ("cursor_mode", CURSOR_IN_PICTURE.into()), ("multiple", false.into())]);
        let devices = ask.pointer.then(|| (REMOTE, "SelectDevices", Options::from([("types", POINTER.into())])));
        for (interface, method, options) in devices.into_iter().chain([(CAST, "SelectSources", screen)]) {
            match desk.ask(interface, method, Some(&portal.session), options)? {
                Said::Yes(_) => {}
                Said::No => return Ok(None),
                Said::Nothing => return Err(failed(method)),
            }
        }
        // Here the user is asked. From now on whatever is not a yes with a monitor is a no: they were asked for
        // a second monitor, and nothing else may be shown in its place.
        let said = desk.ask(main, "Start", Some(&portal.session), Options::new());
        let Ok(Said::Yes(result)) = said.inspect_err(|e| log::warn!("The desktop did not ask for the second monitor: {e}")) else { return Ok(None) };
        let stream = &result["streams"][0];
        let number = |v: &Value| v.as_u64().and_then(|n| u32::try_from(n).ok());
        let Some(node) = number(&stream[0]) else {
            log::warn!("The desktop said yes, but gave no monitor: {result}");
            return Ok(None);
        };
        portal.node = node;
        let size = &stream[1]["size"];
        portal.size = number(&size[0]).zip(number(&size[1])).unwrap_or(ask.size);
        log::info!("A second monitor from the desktop: {}x{}", portal.size.0, portal.size.1);
        Ok(Some(portal))
    }

    pub fn is_open(&self) -> bool {
        !self.closed.is_set()
    }

    /// A new connection to PipeWire, for one program that takes the picture. None: it is over.
    pub fn remote(&self) -> Option<OwnedFd> {
        if !self.is_open() {
            return None;
        }
        let reply = block_on(self.conn.call_method(Some(PORTAL), PATH, Some(CAST), "OpenPipeWireRemote", &(&self.session, Options::new())));
        reply.and_then(|m| m.body().deserialize::<zbus::OwnedFd>()).map(Into::into).inspect_err(|e| log::warn!("No picture of the second monitor: {e}")).ok()
    }

    /// End it: the monitor goes away
    pub fn close(&self) {
        if self.let_go.swap(true, Ordering::AcqRel) {
            return;
        }
        if self.is_open() {
            self.closed.set();
            if let Err(e) = block_on(self.conn.call_method(Some(PORTAL), &self.session, Some("org.freedesktop.portal.Session"), "Close", &())) {
                log::debug!("closing the second monitor: {e}");
            }
        }
        let _ = block_on(self.conn.clone().close());
    }
}

impl Drop for Portal {
    fn drop(&mut self) {
        self.close();
    }
}

/// The kinds of screens the portal can show
fn kinds(conn: &Connection) -> zbus::Result<u32> {
    let reply = block_on(conn.call_method(Some(PORTAL), PATH, Some("org.freedesktop.DBus.Properties"), "Get", &(CAST, "AvailableSourceTypes")))?;
    Ok(arguments(&reply).first().and_then(Value::as_u64).unwrap_or(0) as u32)
}

/// What the portal says goes to `answers`, and the end of the session into `closed`
fn listen(conn: &Connection, closed: Arc<Event>, answers: std::sync::mpsc::Sender<(String, u64, Value)>, on_close: impl Fn() + Send + 'static) -> zbus::Result<()> {
    let rule = format!("type='signal',sender='{PORTAL}'");
    let mut stream = block_on(MessageStream::for_match_rule(rule.as_str(), conn, None))?;
    let run = move || {
        while let Some(Ok(msg)) = block_on(std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx))) {
            let head = msg.header();
            match (head.interface().map(|i| i.as_str()), head.member().map(|m| m.as_str())) {
                (Some("org.freedesktop.portal.Request"), Some("Response")) => {
                    let mut said = arguments(&msg).into_iter();
                    let code = said.next().and_then(|c| c.as_u64()).unwrap_or(2);
                    let of = head.path().map(|p| p.to_string()).unwrap_or_default();
                    let _ = answers.send((of, code, said.next().unwrap_or_default()));
                }
                (Some("org.freedesktop.portal.Session"), Some("Closed")) => break, // we have only one
                _ => {}
            }
        }
        // The bus may be gone, too
        if !closed.is_set() {
            log::info!("The desktop ended the second monitor");
            closed.set();
            on_close();
        }
    };
    thread::Builder::new().name("display-portal".into()).spawn(run).map(drop).map_err(|e| zbus::Error::Failure(e.to_string()))
}

impl Pointer for Portal {
    fn apply(&self, input: Input) -> bool {
        if !self.is_open() {
            return false;
        }
        // Nobody waits for an answer: a drag is many of these
        let event = |method| Message::method_call(PATH, method).destination(PORTAL).interface(REMOTE).with_flags(Flags::NO_REPLY_EXPECTED);
        let (session, none) = (&self.session, Options::new);
        let pressed = |right, down| event("NotifyPointerButton").build(&(session, none(), button(right), u32::from(down)));
        let messages = match input {
            Input::Point { what, x, y, right } => {
                let (w, h) = self.size;
                let place = event("NotifyPointerMotionAbsolute").build(&(session, none(), self.node, x * f64::from(w), y * f64::from(h)));
                vec![Some(place), (what != Touch::Move).then(|| pressed(right, what == Touch::Down))]
            }
            Input::Relative { dx, dy } => vec![Some(event("NotifyPointerMotion").build(&(session, none(), dx, dy)))],
            Input::Button { right, down } => vec![Some(pressed(right, down))],
            Input::Wheel(steps) => vec![Some(event("NotifyPointerAxisDiscrete").build(&(session, none(), 0u32, steps)))],
        };
        let sent = messages.into_iter().flatten().try_for_each(|m| block_on(self.conn.send(&m?)));
        sent.inspect_err(|e| log::warn!("The desktop did not take the pointer: {e}")).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::os::fd::AsFd;
    use std::process::{Child, Command, Stdio};
    use std::sync::Mutex;

    use super::*;
    use crate::program::on_path;
    use crate::util::{Lock, TempDir};

    const REQUEST: &str = "/org/freedesktop/portal/desktop/request/1_2/";
    const SESSION: &str = "/org/freedesktop/portal/desktop/session/1_2/aurora";

    /// A bus of our own, that starts nothing by itself
    struct Bus(Child, String, #[expect(dead_code, reason = "it is there for as long as the bus")] TempDir);

    impl Bus {
        fn start() -> Option<Bus> {
            let folder = TempDir::new();
            let conf = folder.path().join("bus.conf");
            std::fs::write(&conf, format!(r#"<busconfig><type>session</type><listen>unix:dir={}</listen><policy context="default"><allow send_destination="*"
                eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy></busconfig>"#, folder.path().display())).unwrap();
            let mut child = Command::new(on_path("dbus-daemon")?).arg("--config-file").arg(conf).args(["--nofork", "--print-address=1"])
                .stdout(Stdio::piped()).spawn().unwrap();
            let mut address = String::new();
            BufReader::new(child.stdout.take().unwrap()).read_line(&mut address).unwrap();
            Some(Bus(child, address.trim().into(), folder))
        }
    }

    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// What the desktop makes of a request: the code and the size and node of a monitor, or no answer
    type Plan = fn(&str) -> Option<(u32, Option<(u32, Option<(i32, i32)>)>)>;

    /// A desktop with a portal
    struct Desktop {
        conn: Connection,
        /// What it was asked for
        calls: Arc<Mutex<Vec<(String, Value)>>>,
        me: Arc<Mutex<String>>,
    }

    impl Desktop {
        fn start(bus: &Bus, kinds: u32, plan: Plan) -> Desktop {
            let conn = block_on(Builder::address(bus.1.as_str()).build()).unwrap();
            let mut stream = MessageStream::from(&conn);
            block_on(conn.call_method(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", Some("org.freedesktop.DBus"), "RequestName", &(PORTAL, 4u32))).unwrap();
            let desktop = Desktop { conn: conn.clone(), calls: Arc::default(), me: Arc::default() };
            let (calls, me) = (desktop.calls.clone(), desktop.me.clone());
            thread::spawn(move || {
                while let Some(Ok(msg)) = block_on(std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx))) {
                    let head = msg.header();
                    if head.message_type() != zbus::message::Type::MethodCall {
                        continue;
                    }
                    let (method, sender) = (head.member().unwrap().to_string(), head.sender().unwrap().to_string());
                    let interface = head.interface().unwrap().rsplit('.').next().unwrap().to_string();
                    let args = arguments(&msg);
                    *me.hold() = sender.clone();
                    calls.hold().push((format!("{interface}.{method}"), Value::Array(args.clone())));
                    let reply = Message::method_return(&head);
                    let send = |m: zbus::Result<Message>| block_on(conn.send(&m.unwrap())).unwrap();
                    match method.as_str() {
                        "Get" => send(reply.build(&Variant::from(kinds))),
                        "OpenPipeWireRemote" => send(reply.build(&zbus::Fd::from(std::fs::File::open("/dev/null").unwrap().as_fd()))),
                        "Close" => send(reply.build(&())),
                        _ if method.starts_with("Notify") => {}
                        _ => {
                            let path = format!("{REQUEST}{}", calls.hold().len());
                            let answer = |path: &str, code: u32, result: Options| {
                                let signal = Message::signal(path.to_string(), "org.freedesktop.portal.Request", "Response").destination(sender.as_str());
                                send(signal.build(&(code, result)));
                            };
                            let mut result = Options::new();
                            if method == "CreateSession" {
                                result.insert("session_handle", SESSION.into());
                            }
                            answer("/some/other/request", 1, Options::new());
                            let said = plan(&method);
                            // Sometimes the answer is there before the name of the request
                            let early = method == "SelectSources";
                            if !early {
                                send(reply.build(&ObjectPath::try_from(path.as_str()).unwrap()));
                            }
                            if let Some((code, monitor)) = said {
                                if let Some((node, size)) = monitor {
                                    let more: Options = size.map(|s| ("size", Variant::from(s))).into_iter().collect();
                                    result.insert("streams", Variant::from(vec![(node, more)]));
                                }
                                answer(&path, code, result);
                            }
                            if early {
                                send(Message::method_return(&head).build(&ObjectPath::try_from(path.as_str()).unwrap()));
                            }
                        }
                    }
                }
            });
            desktop
        }

        fn calls(&self) -> Vec<String> {
            self.calls.hold().iter().map(|(name, _)| name.clone()).collect()
        }

        /// What came with the last call of this name, without the session and the options. Waits for it.
        fn told(&self, method: &str) -> Value {
            for _ in 0..500 {
                if let Some((_, args)) = self.calls.hold().iter().rev().find(|(name, _)| name == method) {
                    assert_eq!(args[0], SESSION);
                    return Value::Array(args.as_array().unwrap()[1..].iter().filter(|v| !v.is_object()).cloned().collect());
                }
                thread::sleep(Duration::from_millis(10));
            }
            panic!("no {method}");
        }
    }

    fn open(bus: &Bus, pointer: bool, on_close: impl Fn() + Send + 'static) -> Result<Option<Portal>> {
        Portal::open(&Ask { bus: Some(&bus.1), pointer, size: (1600, 1000), patience: Duration::from_millis(500) }, on_close)
    }

    fn fine(method: &str) -> Option<(u32, Option<(u32, Option<(i32, i32)>)>)> {
        Some((0, (method == "Start").then_some((42, Some((1920, 1200))))))
    }

    #[test]
    fn a_second_monitor() {
        let Some(bus) = Bus::start() else { return };
        let desktop = Desktop::start(&bus, 7, fine);
        let (send, closed) = channel();
        let portal = open(&bus, true, move || send.send(()).unwrap()).unwrap().expect("a monitor");
        assert_eq!((portal.node, portal.size, portal.is_open()), (42, (1920, 1200), true));
        assert_eq!(desktop.calls(), ["Properties.Get", "RemoteDesktop.CreateSession", "RemoteDesktop.SelectDevices", "ScreenCast.SelectSources", "RemoteDesktop.Start"]);
        let options = |method: &str| desktop.calls.hold().iter().find(|(name, _)| name.ends_with(method)).unwrap().1[1].clone();
        assert_eq!(options("SelectDevices"), serde_json::json!({"types": 2}));
        assert_eq!(options("SelectSources"), serde_json::json!({"types": 4, "cursor_mode": 2, "multiple": false}));
        let fd = portal.remote().expect("a connection");
        assert_eq!(std::fs::read_link(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&fd))).unwrap().to_str(), Some("/dev/null"));

        for (input, method, told) in [
            (Input::Point { what: Touch::Move, x: 0.5, y: 0.25, right: false }, "PointerMotionAbsolute", serde_json::json!([42, 960.0, 300.0])),
            (Input::Relative { dx: 1.5, dy: -2.0 }, "PointerMotion", serde_json::json!([1.5, -2.0])),
            (Input::Wheel(-1), "PointerAxisDiscrete", serde_json::json!([0, -1])),
            (Input::Button { right: true, down: true }, "PointerButton", serde_json::json!([0x111, 1])),
        ] {
            assert!(portal.apply(input));
            assert_eq!(desktop.told(&format!("RemoteDesktop.Notify{method}")), told);
        }
        let before = desktop.calls().len();
        assert!(portal.apply(Input::Point { what: Touch::Down, x: 1.0, y: 1.0, right: false }) && portal.apply(Input::Point { what: Touch::Up, x: 1.0, y: 1.0, right: false }));
        while desktop.calls().len() < before + 4 {
            thread::sleep(Duration::from_millis(5));
        }
        let point = |i: usize| desktop.calls.hold()[before + i].1.as_array().unwrap()[2..].to_vec();
        assert_eq!([point(0), point(1), point(2), point(3)].map(Value::from),
                   [serde_json::json!([42, 1920.0, 1200.0]), serde_json::json!([0x110, 1]), serde_json::json!([42, 1920.0, 1200.0]), serde_json::json!([0x110, 0])]);

        // The user ends it on the desktop
        let end = Message::signal(SESSION, "org.freedesktop.portal.Session", "Closed").destination(desktop.me.hold().as_str()).build(&Options::new()).unwrap();
        block_on(desktop.conn.send(&end)).unwrap();
        closed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!portal.is_open() && portal.remote().is_none() && !portal.apply(Input::Wheel(1)));
        drop(portal);
        assert!(!desktop.calls().contains(&"Session.Close".into()), "it is closed already");
    }

    #[test]
    fn it_goes_away_with_us() {
        let Some(bus) = Bus::start() else { return };
        // This one does not say how large it is
        let desktop = Desktop::start(&bus, 4, |method| Some((0, (method == "Start").then_some((7, None)))));
        let (send, closed) = channel();
        let portal = open(&bus, false, move || send.send(()).unwrap()).unwrap().expect("a monitor");
        assert_eq!((portal.node, portal.size), (7, (1600, 1000)));
        assert_eq!(desktop.calls(), ["Properties.Get", "ScreenCast.CreateSession", "ScreenCast.SelectSources", "ScreenCast.Start"], "no pointer asked for");
        portal.close();
        assert!(!portal.is_open());
        drop(portal);
        assert_eq!(desktop.calls().iter().filter(|c| *c == "Session.Close").count(), 1);
        assert!(closed.recv_timeout(Duration::from_millis(200)).is_err(), "nobody is told of what they did");
    }

    #[test]
    fn no_means_no() {
        let plans: [Plan; 6] = [
            |method| Some((u32::from(method == "Start"), None)),
            |method| Some((2 * u32::from(method == "Start"), None)),
            |method| (method != "Start").then_some((0, None)), // nobody answers
            |_| Some((0, None)),                               // a yes without a monitor
            |method| Some((u32::from(method == "SelectSources"), None)),
            |method| Some((u32::from(method == "SelectDevices"), None)),
        ];
        for (i, plan) in plans.into_iter().enumerate() {
            let Some(bus) = Bus::start() else { return };
            let desktop = Desktop::start(&bus, 7, plan);
            let error = open(&bus, true, || {}).err().unwrap_or_else(|| panic!("plan {i} is a no"));
            assert_eq!(error.to_string(), "Screen sharing was not allowed");
            assert_eq!(desktop.calls().last().unwrap(), "Session.Close");
        }
    }

    #[test]
    fn a_desktop_without_one() {
        let Some(bus) = Bus::start() else { return };
        assert!(open(&bus, true, || {}).unwrap().is_none(), "no portal");
        let screens = Desktop::start(&bus, 3, fine);
        assert!(open(&bus, true, || {}).unwrap().is_none(), "only real screens");
        assert_eq!(screens.calls(), ["Properties.Get"], "and nobody is asked for one");
        let bus = Bus::start().unwrap();
        let _broken = Desktop::start(&bus, 7, |_| Some((2, None)));
        let (told, thread) = channel::<()>();
        assert!(open(&bus, true, move || told.send(()).unwrap()).unwrap().is_none());
        assert_eq!(thread.recv_timeout(Duration::from_secs(5)), Err(std::sync::mpsc::RecvTimeoutError::Disconnected), "its thread has ended, and told nobody");
        assert!(Portal::open(&Ask { bus: Some("unix:path=/none"), pointer: true, size: (1, 1), patience: Duration::ZERO }, || {}).unwrap().is_none());
    }
}
