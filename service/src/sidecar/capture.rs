// SPDX-License-Identifier: GPL-2.0-only
//! The pictures of a display: another program takes them and writes JPEGs, and `Hub` has the newest one at
//! hand for everybody who shows it.

use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::Source;
use crate::program::{ask, free, on_path};
use crate::util::{Event, Lock, TempDir};
use crate::Error;

/// What is larger than this is no picture
const MAX_PICTURE: usize = 32 << 20;
/// So often a program that has worked is started again without a picture coming
const RETRIES: u32 = 5;
const PAUSE: Duration = Duration::from_secs(1);
const START: &[u8] = b"\xff\xd8";
const END: &[u8] = b"\xff\xd9";
/// The smallest JPEG there is, for when nothing else works
const DOT: &[u8] = include_bytes!("dot.jpg");

/// The pictures in a stream of JPEGs, each as soon as its last byte is there
struct Pictures<R> {
    from: R,
    buf: Vec<u8>,
    /// Up to here there is no end of a picture
    seen: usize,
}

impl<R: Read> Pictures<R> {
    fn new(from: R) -> Self {
        Pictures { from, buf: Vec::new(), seen: 0 }
    }
}

fn find(buf: &[u8], from: usize, mark: &[u8]) -> Option<usize> {
    buf.get(from..)?.windows(mark.len()).position(|w| w == mark).map(|at| from + at)
}

impl<R: Read> Iterator for Pictures<R> {
    type Item = Vec<u8>;

    fn next(&mut self) -> Option<Vec<u8>> {
        const PIECE: usize = 64 << 10;
        let buf = &mut self.buf;
        loop {
            if !buf.starts_with(START) {
                // Its last byte may be the first half of a mark
                let junk = find(buf, 0, START).unwrap_or(buf.len().saturating_sub(1));
                buf.drain(..junk);
                self.seen = 0;
            }
            if buf.starts_with(START) {
                if let Some(at) = find(buf, self.seen.max(START.len()), END) {
                    let rest = buf.split_off(at + END.len());
                    self.seen = 0;
                    return Some(std::mem::replace(buf, rest));
                }
                self.seen = buf.len() - 1;
                if buf.len() > MAX_PICTURE {
                    buf.clear();
                }
            }
            let before = buf.len();
            buf.resize(before + PIECE, 0);
            let n = loop {
                match self.from.read(&mut buf[before..]) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    other => break other.unwrap_or(0),
                }
            };
            buf.truncate(before + n);
            if n == 0 {
                return None;
            }
        }
    }
}

// ------------------------------------------------------------------------------------------- how to get them

/// What the pictures should be like
#[derive(Clone, Debug)]
pub struct Wanted {
    pub source: Source,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub quality: u32,
    /// Of a PipeWire stream that is there already
    pub node: Option<String>,
}

/// One way to get them
pub struct Plan {
    pub name: &'static str,
    pub how: How,
}

pub enum How {
    /// It writes them until it ends
    Program(Command),
    /// It writes one to a file each time, so often
    Screenshots(PathBuf, Duration),
    /// Always the same one
    Still,
}

impl Wanted {
    pub fn within_limits(self) -> Wanted {
        Wanted { fps: self.fps.clamp(1, 60), quality: self.quality.clamp(20, 95), width: self.width.clamp(64, 8192), height: self.height.clamp(64, 8192), ..self }
    }

    fn ffmpeg(&self, program: &Path, input: &[&str], more: &[&str]) -> Command {
        let mut c = Command::new(program);
        // Its scale goes the other way: 2 is the best
        let quality = ((100 - self.quality) / 4).max(2).to_string();
        c.args(["-hide_banner", "-loglevel", "error"]).args(input).args(more).args(["-q:v", &quality, "-f", "mjpeg", "pipe:1"]);
        c
    }

    fn test_picture(&self) -> Plan {
        let picture = format!("testsrc2=size={}x{}:rate={}", self.width, self.height, self.fps);
        match on_path("ffmpeg") {
            Some(ffmpeg) => Plan { name: "ffmpeg-test", how: How::Program(self.ffmpeg(&ffmpeg, &["-re", "-f", "lavfi", "-i", &picture], &[])) },
            None => Plan { name: "static-test", how: How::Still },
        }
    }

    /// What this computer can do without a portal
    pub fn plan(&self) -> Plan {
        let of = |sources: &[Source]| sources.contains(&self.source);
        if of(&[Source::Auto, Source::Pipewire]) && let (Some(gst), Some(node)) = (on_path("gst-launch-1.0"), &self.node) {
            let size = format!("video/x-raw,width={},height={},framerate={}/1", self.width, self.height, self.fps);
            let mut c = Command::new(gst);
            c.args(["-q", "pipewiresrc"]).arg(format!("path={node}")).args(["do-timestamp=true", "!", "videoconvert", "!", "videoscale", "!", &size, "!"]);
            return Plan { name: "gstreamer-pipewire", how: How::Program(self.jpegs(c)) };
        }
        if of(&[Source::Auto, Source::X11]) && let (Some(ffmpeg), Some(screen)) = (on_path("ffmpeg"), std::env::var("DISPLAY").ok().filter(|d| !d.is_empty())) {
            let (rate, size) = (self.fps.to_string(), format!("scale={}:{}:force_original_aspect_ratio=decrease", self.width, self.height));
            return Plan { name: "ffmpeg-x11", how: How::Program(self.ffmpeg(&ffmpeg, &["-f", "x11grab", "-framerate", &rate, "-i", &screen], &["-vf", &size])) };
        }
        if of(&[Source::Auto]) && let Some(spectacle) = on_path("spectacle") {
            return Plan { name: "spectacle-poll", how: How::Screenshots(spectacle, Duration::from_secs(1) / self.fps.min(10)) };
        }
        self.test_picture()
    }

    /// The stream of a virtual monitor, over a PipeWire connection of its own. One second without a change on
    /// the monitor still has ten pictures: who begins to look then has one at once.
    pub fn from_portal(&self, gst: &Path, remote: OwnedFd, node: u32) -> Command {
        let mut c = Command::new(gst);
        c.args(["-q", "pipewiresrc"]).args([format!("fd={}", remote.as_raw_fd()), format!("path={node}")])
            .args(["do-timestamp=true", "keepalive-time=100", "!", "videorate", "drop-only=true"]).arg(format!("max-rate={}", self.fps))
            .args(["!", "videoconvert", "!"]);
        let keep = move || {
            // SAFETY: fcntl may be called between fork and exec; the descriptor is ours, and open for as long as the command lives
            match unsafe { libc::fcntl(remote.as_raw_fd(), libc::F_SETFD, 0) } {
                -1 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            }
        };
        // SAFETY: that one system call is all it does
        unsafe { c.pre_exec(keep) };
        self.jpegs(c)
    }

    fn jpegs(&self, mut c: Command) -> Command {
        c.arg("jpegenc").arg(format!("quality={}", self.quality)).args(["!", "fdsink", "fd=1"]);
        c
    }
}

// ------------------------------------------------------------------------------------------------- the newest

#[derive(Default)]
struct Newest {
    picture: Arc<Vec<u8>>,
    /// Counts the pictures; 0: there was none yet
    number: u64,
    backend: &'static str,
    /// No more will come
    over: bool,
}

#[derive(Default)]
pub struct Hub {
    newest: Mutex<Newest>,
    news: Condvar,
    stop: Event,
    /// The program that takes the pictures
    child: Mutex<Option<Child>>,
}

impl Hub {
    /// The newest picture and its number, as soon as there is one after `number`. After `time` also the one
    /// from before. None: there is none yet, or it is over.
    pub fn latest(&self, number: u64, time: Duration) -> Option<(u64, Arc<Vec<u8>>)> {
        let (newest, _) = self.news.wait_timeout_while(self.newest.hold(), time, |n| n.number <= number && !n.over).unwrap_or_else(|e| e.into_inner());
        (newest.number > 0 && !newest.over).then(|| (newest.number, newest.picture.clone()))
    }

    pub fn over(&self) -> bool {
        self.newest.hold().over
    }

    /// There was a picture
    pub fn any(&self) -> bool {
        self.newest.hold().number > 0
    }

    /// Somebody called `stop`
    pub fn stopped(&self) -> bool {
        self.stop.is_set()
    }

    /// Where the pictures come from
    pub fn backend(&self) -> &'static str {
        self.newest.hold().backend
    }

    pub fn stop(&self) {
        self.stop.set();
        self.end();
        self.interrupt();
    }

    /// End the program that runs now
    pub fn interrupt(&self) {
        if let Some(child) = &mut *self.child.hold() {
            let _ = child.kill();
        }
    }

    pub(super) fn publish(&self, picture: Vec<u8>) {
        let mut newest = self.newest.hold();
        newest.picture = Arc::new(picture);
        newest.number += 1;
        self.news.notify_all();
    }

    pub(super) fn end(&self) {
        self.newest.hold().over = true;
        self.news.notify_all();
    }

    /// Take pictures the way `plan` says until that ends for good, or somebody stops it. `plan` is asked
    /// again before each new try; None ends it. What is `shared` is what the user agreed to show: when that
    /// ends nothing else takes its place.
    pub fn capture(&self, wanted: &Wanted, shared: bool, plan: impl FnMut() -> Option<Plan>) {
        if !self.programs(plan) && !shared && !self.stop.is_set() {
            log::info!("The capture gave no picture: showing a test picture");
            self.still(wanted);
        }
        self.end();
    }

    /// False: not one picture came
    fn programs(&self, mut plan: impl FnMut() -> Option<Plan>) -> bool {
        let (mut worked, mut failed) = (false, 0);
        while !self.stop.is_set() {
            let Some(Plan { name, how }) = plan() else { break };
            self.newest.hold().backend = name;
            log::info!("Pictures come from {name}");
            let any = match how {
                How::Program(command) => self.follow(command),
                How::Screenshots(program, every) => return self.screenshots(&program, every),
                How::Still => return false,
            };
            (worked, failed) = if any { (true, 0) } else { (worked, failed + 1) };
            if failed >= if worked { RETRIES } else { 1 } || self.stop.wait(PAUSE) {
                break;
            }
        }
        worked
    }

    /// Publish what it writes until it ends. True if there was a picture.
    fn follow(&self, mut command: Command) -> bool {
        let from = {
            let mut child = self.child.hold();
            if self.stop.is_set() {
                return false; // stop() has already looked for a program to end
            }
            match free(&mut command).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() {
                Ok(new) => child.insert(new).stdout.take().unwrap(),
                Err(e) => {
                    log::warn!("The capture did not start: {}", Error::from(e));
                    return false;
                }
            }
        };
        let mut any = false;
        for picture in Pictures::new(from) {
            any = true;
            self.publish(picture);
        }
        if let Some(mut child) = self.child.hold().take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        any
    }

    fn screenshots(&self, program: &Path, every: Duration) -> bool {
        let folder = match TempDir::make() {
            Ok(folder) => folder,
            Err(e) => {
                log::warn!("No folder for the screenshots: {e}");
                return false;
            }
        };
        let file = folder.path().join("screen.jpg");
        let (mut worked, mut failed) = (false, 0);
        while !self.stop.is_set() && failed < RETRIES {
            let next = Instant::now() + every;
            let taken = self.run(Command::new(program).args(["-b", "-n", "-f", "-o"]).arg(&file), Duration::from_secs(3));
            match std::fs::read(&file) {
                Ok(picture) if picture.starts_with(START) && taken => {
                    self.publish(picture);
                    (worked, failed) = (true, 0);
                }
                _ => failed += 1,
            }
            self.stop.wait(next.saturating_duration_since(Instant::now()));
        }
        worked
    }

    /// Run it for at most this long, and not for longer than we are wanted. True if it worked.
    fn run(&self, command: &mut Command, time: Duration) -> bool {
        let end = Instant::now() + time;
        let nothing = free(command).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let Ok(mut child) = nothing.spawn() else { return false };
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) if Instant::now() < end && !self.stop.wait(Duration::from_millis(5)) => {}
                _ => break,
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        false
    }

    /// One picture, again and again, so that whoever looks sees that the connection is alive
    fn still(&self, wanted: &Wanted) {
        self.newest.hold().backend = "static-test";
        let one = Wanted { fps: 1, ..wanted.clone() }.test_picture();
        let made = match one.how {
            How::Program(mut c) => ask(c.args(["-frames:v", "1"]), Duration::from_secs(5)).ok().filter(|(p, done)| *done && p.starts_with(START)).map(|(p, _)| p),
            _ => None,
        };
        let picture = made.unwrap_or_else(|| DOT.to_vec());
        while !self.stop.is_set() {
            self.publish(picture.clone());
            self.stop.wait(Duration::from_millis(500));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufReader, Cursor};
    use std::sync::mpsc::channel;

    use super::*;

    fn picture(of: &[u8]) -> Vec<u8> {
        [START, of, END].concat()
    }

    /// Gives this many bytes at a time
    struct Trickle(Cursor<Vec<u8>>, usize);

    impl Read for Trickle {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.1.min(buf.len());
            self.0.read(&mut buf[..n])
        }
    }

    #[test]
    fn pictures_survive_any_split() {
        let want = [picture(&[b'a'; 50]), picture(b"b\xff\x00c"), picture(b"")];
        let data = [b"junk\xff", &want[0][..], &want[1], b"\xff", &want[2], b"\xff\xd8half"].concat();
        for size in 1..=data.len() {
            let got: Vec<_> = Pictures::new(Trickle(Cursor::new(data.clone()), size)).collect();
            assert_eq!(got, want, "pieces of {size}");
        }
        assert_eq!(Pictures::new(&b""[..]).count(), 0);
    }

    #[test]
    fn what_never_ends_is_no_picture() {
        let endless = START.chain(std::io::repeat(7).take(MAX_PICTURE as u64 + 1)).chain(Cursor::new(picture(b"x")));
        assert_eq!(Pictures::new(BufReader::with_capacity(1 << 16, endless)).collect::<Vec<_>>(), [picture(b"x")]);
    }

    fn wanted(source: Source) -> Wanted {
        Wanted { source, width: 640, height: 400, fps: 20, quality: 80, node: None }
    }

    fn sh(script: &str) -> Option<Plan> {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        Some(Plan { name: "sh", how: How::Program(c) })
    }

    const ONE: &str = r"printf '\377\330x\377\331'";

    #[test]
    fn a_share_that_ended_is_not_replaced() {
        for script in [ONE, "exit 1"] {
            let (hub, mut plans) = (Hub::default(), vec![None, sh(script)]);
            hub.capture(&wanted(Source::Auto), true, || plans.pop().unwrap());
            assert!(hub.over() && !hub.stopped() && hub.backend() == "sh" && hub.any() == (script == ONE));
            assert_eq!(hub.latest(0, Duration::from_secs(9)), None);
        }
    }

    #[test]
    fn a_capture_that_died_comes_back() {
        let (hub, mut plans) = (Arc::new(Hub::default()), vec![sh(r"printf '\377\330y\377\331'; exec sleep 30"), sh(ONE)]);
        let (runs, (send, done)) = (hub.clone(), channel());
        std::thread::spawn(move || {
            runs.capture(&wanted(Source::Auto), false, || plans.pop().unwrap());
            send.send(()).unwrap();
        });
        assert_eq!(hub.latest(0, Duration::from_secs(8)).unwrap(), (1, picture(b"x").into()));
        assert_eq!(hub.latest(1, Duration::from_secs(8)).unwrap(), (2, picture(b"y").into()));
        assert_eq!(hub.latest(2, Duration::from_millis(50)).unwrap(), (2, picture(b"y").into()), "again, if there is no new one");
        assert!(!hub.over());
        let began = Instant::now();
        hub.stop();
        done.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(began.elapsed() < Duration::from_secs(1) && hub.over() && hub.child.hold().is_none());
        // Once stopped nothing starts any more
        hub.capture(&wanted(Source::Auto), false, || panic!("asked for a plan"));
    }

    #[test]
    fn something_to_see_when_nothing_works() {
        let hub = Arc::new(Hub::default());
        let runs = hub.clone();
        let thread = std::thread::spawn(move || runs.capture(&wanted(Source::Auto), false, || sh("exit 1")));
        let (_, picture) = hub.latest(0, Duration::from_secs(10)).unwrap();
        assert!(picture.starts_with(START) && picture.ends_with(END) && hub.backend() == "static-test");
        hub.stop();
        thread.join().unwrap();
    }

    #[test]
    fn screenshots() {
        let folder = TempDir::new();
        let program = folder.path().join("shoot");
        // Works the second time, and hangs once it is told to
        let script = format!("#!/bin/sh\n[ \"$1 $2 $3 $4\" = '-b -n -f -o' ] || exit 9\n{ONE} >\"$5\"\ncd \"${{0%/*}}\"; [ -e hang ] && {{ touch hangs; exec sleep 30; }}; [ -e again ] || {{ touch again; exit 1; }}\n");
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let hub = Arc::new(Hub::default());
        let (runs, mut plans) = (hub.clone(), vec![Plan { name: "shoot", how: How::Screenshots(program, Duration::from_millis(10)) }]);
        let thread = std::thread::spawn(move || runs.capture(&wanted(Source::Auto), false, || plans.pop()));
        assert_eq!(hub.latest(2, Duration::from_secs(10)).unwrap().1, picture(b"x").into());
        std::fs::write(folder.path().join("hang"), "").unwrap();
        while !folder.path().join("hangs").exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
        let began = Instant::now();
        hub.stop();
        thread.join().unwrap();
        assert!(began.elapsed() < Duration::from_secs(1));
    }

    /// The command for the portal, with a test source in place of the screen
    #[test]
    fn the_real_pipeline() {
        let Some(gst) = on_path("gst-launch-1.0") else { return };
        let real = wanted(Source::Portal).from_portal(&gst, std::fs::File::open("/dev/null").unwrap().into(), 7);
        let args: Vec<_> = real.get_args().map(|a| a.to_str().unwrap()).collect();
        assert!(args[..2] == ["-q", "pipewiresrc"] && args[2].starts_with("fd=") && args[3] == "path=7", "{args:?}");
        let at = args.iter().position(|a| *a == "!").unwrap();
        let mut test = Command::new(&gst);
        test.args(["-q", "videotestsrc", "is-live=true", "!", "video/x-raw,framerate=60/1,width=640,height=400"]).args(&args[at..]);
        let mut child = test.stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        let mut pictures = Pictures::new(child.stdout.take().unwrap());
        pictures.next().expect("a picture");
        let began = Instant::now();
        assert_eq!(pictures.by_ref().take(20).count(), 20);
        let took = began.elapsed().as_secs_f64();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!((0.7..1.4).contains(&took), "20 pictures took {took} s");
    }

    /// The program gets the connection to PipeWire, and nobody else does
    #[test]
    fn the_connection_is_handed_over() {
        let file = std::fs::File::open("/dev/null").unwrap();
        let fd = file.as_raw_fd();
        let folder = TempDir::new();
        let program = folder.path().join("gst");
        std::fs::write(&program, format!("#!/bin/sh\nreadlink /proc/self/fd/{fd}\n")).unwrap();
        std::fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let mut c = wanted(Source::Portal).from_portal(&program, file.into(), 7);
        assert_eq!(c.output().unwrap().stdout, b"/dev/null\n");
        // SAFETY: only asks for the flags of a descriptor that `c` still has
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, libc::FD_CLOEXEC);
    }
}
