// SPDX-License-Identifier: GPL-2.0-only
//! What a finger or a pen does on the other device, and a pointer of this computer that does the same when
//! there is no portal for it.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::sync::Mutex;

use serde_json::Value;

use crate::util::Lock;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Touch {
    Down,
    Move,
    Up,
}

/// One thing that happened there
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Input {
    /// At a place of the picture, each way from 0 to 1
    Point { what: Touch, x: f64, y: f64, right: bool },
    /// As on a touchpad
    Relative { dx: f64, dy: f64 },
    Button { right: bool, down: bool },
    /// 1: further down, -1: back up
    Wheel(i32),
}

impl Input {
    /// The page may send anything: what is no number counts as none. None if nothing happened, or something
    /// we do not know.
    pub fn read(v: &Value) -> Option<Input> {
        let number = |key: &str| v[key].as_f64().unwrap_or(0.0);
        let (place, right) = (|key| number(key).clamp(0.0, 1.0), number("button") == 2.0);
        let point = |what| Some(Input::Point { what, x: place("x"), y: place("y"), right });
        match v["type"].as_str()? {
            "down" => point(Touch::Down),
            "move" => point(Touch::Move),
            "up" => point(Touch::Up),
            "rel" => Some(Input::Relative { dx: number("dx"), dy: number("dy") }).filter(|i| *i != Input::Relative { dx: 0.0, dy: 0.0 }),
            "btn" => Some(Input::Button { right, down: number("state") != 0.0 }),
            "wheel" => Some(number("deltaY")).filter(|dy| *dy != 0.0).map(|dy| Input::Wheel(if dy > 0.0 { 1 } else { -1 })),
            _ => None,
        }
    }
}

/// Something that moves the pointer here
pub trait Pointer: Send + Sync {
    /// False: it does not work any more
    fn apply(&self, input: Input) -> bool;
}

const BUTTONS: [libc::c_int; 2] = [0x110, 0x111]; // BTN_LEFT, BTN_RIGHT

/// The number the system has for a button
pub fn button(right: bool) -> libc::c_int {
    BUTTONS[usize::from(right)]
}

// ---------------------------------------------------------------------------------------- one from the kernel

const SYN: u16 = 0;
const KEY: u16 = 1;
const REL: u16 = 2;
const ABS: u16 = 3;
const WHEEL: u16 = 8;
const FAR: i32 = 32767;

/// A mouse that knows places, as virtual machines have one: every desktop takes it for a pointer. Only for
/// those who may open /dev/uinput. The kernel removes it when this is dropped.
pub struct Tablet(Mutex<File>);

impl Tablet {
    pub fn open(name: &str) -> io::Result<Tablet> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = File::options().write(true).custom_flags(libc::O_NONBLOCK).open("/dev/uinput")?;
        let done = |rc: libc::c_int| if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) };
        // SAFETY: the calls take a number, or a pointer to the struct that belongs to them, which lives until they return
        unsafe {
            let fd = file.as_raw_fd();
            for kind in [KEY, ABS, REL] {
                done(libc::ioctl(fd, request(100, 4), libc::c_int::from(kind)))?; // UI_SET_EVBIT
            }
            for button in BUTTONS {
                done(libc::ioctl(fd, request(101, 4), button))?; // UI_SET_KEYBIT
            }
            done(libc::ioctl(fd, request(102, 4), libc::c_int::from(WHEEL)))?; // UI_SET_RELBIT
            for axis in 0..2 {
                done(libc::ioctl(fd, request(103, 4), libc::c_int::from(axis)))?; // UI_SET_ABSBIT
                let mut setup: libc::uinput_abs_setup = std::mem::zeroed();
                (setup.code, setup.absinfo.maximum) = (axis, FAR);
                done(libc::ioctl(fd, request(4, size_of_val(&setup)), &setup))?; // UI_ABS_SETUP
            }
            let mut setup: libc::uinput_setup = std::mem::zeroed();
            setup.id = libc::input_id { bustype: 6, vendor: 0x1d6b, product: 0x0104, version: 1 }; // a virtual one
            for (to, from) in setup.name[..79].iter_mut().zip(name.bytes()) {
                *to = from as libc::c_char;
            }
            done(libc::ioctl(fd, request(3, size_of_val(&setup)), &setup))?; // UI_DEV_SETUP
            done(libc::ioctl(fd, 0x5501))?; // UI_DEV_CREATE
        }
        Ok(Tablet(Mutex::new(file)))
    }
}

/// _IOW('U', number, size)
fn request(number: libc::c_ulong, size: usize) -> libc::c_ulong {
    1 << 30 | (size as libc::c_ulong) << 16 | (b'U' as libc::c_ulong) << 8 | number
}

/// What the kernel is told: kind, code and value
fn events(input: Input) -> Vec<(u16, u16, i32)> {
    let mut out = match input {
        Input::Point { what, x, y, right } => {
            let place = |at: f64| (at * f64::from(FAR)).round() as i32;
            let mut out = vec![(ABS, 0, place(x)), (ABS, 1, place(y))];
            if what != Touch::Move {
                out.push((KEY, button(right) as u16, (what == Touch::Down).into()));
            }
            out
        }
        Input::Button { right, down } => vec![(KEY, button(right) as u16, down.into())],
        Input::Wheel(down) => vec![(REL, WHEEL, -down)],
        Input::Relative { .. } => return vec![], // it knows places only
    };
    out.push((SYN, 0, 0));
    out
}

impl Pointer for Tablet {
    fn apply(&self, input: Input) -> bool {
        let mut data = Vec::new();
        for (kind, code, value) in events(input) {
            // struct input_event: the time, which the kernel fills in, then these three
            data.extend_from_slice(&[0; size_of::<libc::timeval>()]);
            data.extend_from_slice(&kind.to_ne_bytes());
            data.extend_from_slice(&code.to_ne_bytes());
            data.extend_from_slice(&value.to_ne_bytes());
        }
        self.0.hold().write_all(&data).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn what_the_page_sends() {
        let point = |what, x, y, right| Some(Input::Point { what, x, y, right });
        for (sent, got) in [
            (json!({"type": "down", "x": 0.5, "y": 0.25, "pressure": 0.8, "button": 0}), point(Touch::Down, 0.5, 0.25, false)),
            (json!({"type": "up", "x": 7, "y": -1, "button": 2}), point(Touch::Up, 1.0, 0.0, true)),
            (json!({"type": "move", "x": "a", "y": null, "button": []}), point(Touch::Move, 0.0, 0.0, false)),
            (json!({"type": "rel", "dx": 1.5, "dy": {}}), Some(Input::Relative { dx: 1.5, dy: 0.0 })),
            (json!({"type": "rel", "dx": {}}), None),
            (json!({"type": "btn", "button": 2, "state": 1}), Some(Input::Button { right: true, down: true })),
            (json!({"type": "btn"}), Some(Input::Button { right: false, down: false })),
            (json!({"type": "wheel", "deltaY": 0.1}), Some(Input::Wheel(1))),
            (json!({"type": "wheel", "deltaY": -120}), Some(Input::Wheel(-1))),
            (json!({"type": "wheel"}), None),
            (json!({"type": ["down"]}), None),
            (json!({}), None),
            (json!([1]), None),
            (json!(7), None),
        ] {
            assert_eq!(Input::read(&sent), got, "{sent}");
        }
    }

    #[test]
    fn as_the_kernel_reads_it() {
        assert_eq!(events(Input::Point { what: Touch::Down, x: 1.0, y: 0.5, right: false }), [(ABS, 0, FAR), (ABS, 1, 16384), (KEY, 0x110, 1), (SYN, 0, 0)]);
        assert_eq!(events(Input::Point { what: Touch::Move, x: 0.0, y: 0.0, right: true }), [(ABS, 0, 0), (ABS, 1, 0), (SYN, 0, 0)]);
        assert_eq!(events(Input::Button { right: true, down: false }), [(KEY, 0x111, 0), (SYN, 0, 0)]);
        assert_eq!(events(Input::Wheel(1)), [(REL, WHEEL, -1), (SYN, 0, 0)]);
        assert_eq!((request(100, 4), request(3, size_of::<libc::uinput_setup>()), request(4, size_of::<libc::uinput_abs_setup>())),
                   (0x4004_5564, 0x405c_5503, 0x401c_5504));
        let folder = crate::util::TempDir::new();
        let path = folder.path().join("events");
        assert!(Tablet(Mutex::new(File::create(&path).unwrap())).apply(Input::Wheel(-1)));
        let data = std::fs::read(path).unwrap();
        assert_eq!(data.len(), 2 * size_of::<libc::input_event>());
        assert_eq!(data[size_of::<libc::timeval>()..][..8], [2, 0, 8, 0, 1, 0, 0, 0]);
    }
}
