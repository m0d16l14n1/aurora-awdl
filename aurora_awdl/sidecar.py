# SPDX-License-Identifier: GPL-2.0-only
"""Clean-room Companion discovery and Wireless Second Display (Sidecar-style) over AWDL.

Provides:
1. Companion discovery (`_companion-link._tcp.local.` and `_aurora-display._tcp.local.`)
   over `awdl0`.
2. A secure, zero-install Wireless Second Display server (`DisplayServer`):
   - On KDE Plasma / GNOME Wayland desktops, requests a real virtual second monitor
     (and native pointer/touch input) through `org.freedesktop.portal.RemoteDesktop` +
     `org.freedesktop.portal.ScreenCast` + PipeWire (`gst-launch-1.0 pipewiresrc`), so
     you can drag windows onto your iPad just like a physical extended display.
   - Falls back cleanly to X11/Spectacle/test capture when running outside a portal session.
   - Enforces one-time 256-bit token pairing bound to an `HttpOnly` session cookie so
     unauthorized devices on the network cannot view the display or inject input.
   - Designed to be launched in one click from `aurora-awdl-gtk`, pushing the one-time
     `.webloc` link straight to the iPad over AWDL (1 tap to open full-screen).
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import fcntl
import hmac
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler
import json
import logging
import math
import os
import secrets
import select
import shutil
import socket
import struct
import subprocess
import threading
import time
from typing import BinaryIO, Callable, Iterator, Optional

from .awdl import ensure_interface_up, ensure_peer_neighbor, get_interface_info
from .http_proto import LocalHTTPServer
from .mdns import (
    COMPANION_SERVICE,
    DISPLAY_SERVICE,
    LinkLocalMdns,
)
from .names import dns_label

LOG = logging.getLogger(__name__)

DISPLAY_DEFAULT_PORT = 8775
MAX_INPUT_BODY = 64 * 1024
MAX_INPUT_EVENTS = 512
CLIENT_TIMEOUT = 60.0
# Unsent bytes the socket takes before we wait. The picture is chosen after the wait, so a slow link
# skips pictures instead of showing old ones.
STREAM_UNSENT = 64 * 1024


def _num(ev: dict, key: str, default: float = 0.0) -> float:
    """A number from an input event. The client may send anything."""
    try:
        val = float(ev.get(key, default))
    except (TypeError, ValueError, OverflowError):
        return default
    return val if math.isfinite(val) else default


# ---------------------------------------------------------------- companion discovery


@dataclass
class CompanionDevice:
    """A peer advertising `_companion-link._tcp.local.` or `_aurora-display._tcp.local.`."""

    service_type: str
    instance: str
    host_name: str
    ipv6: str
    port: int
    model: str = ""
    flags: str = ""
    version: str = ""
    txt: dict[str, str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.txt is None:
            self.txt = {}


def discover_companions(ifname: str = "awdl0", timeout: float = 5.0) -> list[CompanionDevice]:
    """Discover `_companion-link._tcp` and `_aurora-display._tcp` devices over AWDL."""
    info = ensure_interface_up(ifname)
    if info is None:
        return []
    mdns = LinkLocalMdns(
        ifname=info.name,
        on_source=lambda ip: ensure_peer_neighbor(info.name, ip, register=False),
        browse_services=(COMPANION_SERVICE, DISPLAY_SERVICE),
    )
    mdns.start()
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            mdns.send_query(COMPANION_SERVICE)
            mdns.send_query(DISPLAY_SERVICE)
            time.sleep(0.8)
        recs = mdns.services(COMPANION_SERVICE) + mdns.services(DISPLAY_SERVICE)
    finally:
        mdns.stop()

    out: list[CompanionDevice] = []
    for rec in recs:
        if rec.ipv6:
            ensure_peer_neighbor(info.name, rec.ipv6)
        out.append(CompanionDevice(
            service_type=rec.service_type,
            instance=rec.instance,
            host_name=rec.host_name,
            ipv6=rec.ipv6,
            port=rec.port,
            model=rec.txt.get("rpmd") or rec.txt.get("model", ""),
            flags=rec.txt.get("rpfl", ""),
            version=rec.txt.get("rpvr") or rec.txt.get("v", ""),
            txt=dict(rec.txt),
        ))
    return out


# ---------------------------------------------------------------- XDG Portal Virtual Monitor


class PortalVirtualDisplay:
    """Creates a live KWin/Wayland virtual monitor + pointer channel via XDG Desktop Portal."""

    PORTAL_BUS = "org.freedesktop.portal.Desktop"
    PORTAL_PATH = "/org/freedesktop/portal/desktop"
    RD_IFACE = "org.freedesktop.portal.RemoteDesktop"
    SC_IFACE = "org.freedesktop.portal.ScreenCast"
    REQ_IFACE = "org.freedesktop.portal.Request"
    SESS_IFACE = "org.freedesktop.portal.Session"

    def __init__(self, virtual_only: bool = True) -> None:
        self.virtual_only = virtual_only
        self.bus = None
        self.session_handle: str = ""
        self.node_id: int = 0
        self.stream_width: int = 0
        self.stream_height: int = 0
        self.pw_fd: Optional[int] = None
        self._lock = threading.Lock()
        self._active = False
        self._closed_sub = 0
        # The user said no to the prompt, or did not answer it
        self.refused = False

    @property
    def active(self) -> bool:
        return self._active and self.node_id > 0 and self.pw_fd is not None

    def start(self, timeout: float = 45.0) -> bool:
        """Negotiate RemoteDesktop + ScreenCast virtual monitor; returns True on success."""
        if not os.environ.get("DBUS_SESSION_BUS_ADDRESS") and not os.environ.get("XDG_RUNTIME_DIR"):
            return False
        try:
            from gi.repository import Gio, GLib
        except Exception:
            return False
        try:
            bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        except Exception as exc:
            LOG.debug("Portal session bus unavailable: %s", exc)
            return False
        self.bus = bus
        sender_id = bus.get_unique_name().lstrip(":").replace(".", "_")

        def _portal_call(iface: str, method: str, params_sig: str, params_vals: tuple) -> Optional[dict]:
            tok = f"aurora_{secrets.token_hex(6)}"
            req_path = f"/org/freedesktop/portal/desktop/request/{sender_id}/{tok}"
            done_ev = threading.Event()
            result_box: list[tuple[int, dict]] = []

            def _on_resp(_c, _s, _p, _i, _sig, params, _u) -> None:
                code, res = params.unpack()
                result_box.append((int(code), dict(res)))
                done_ev.set()

            sub_id = bus.signal_subscribe(
                self.PORTAL_BUS, self.REQ_IFACE, "Response", req_path, None,
                Gio.DBusSignalFlags.NONE, _on_resp, None,
            )
            try:
                opts = dict(params_vals[-1])
                opts["handle_token"] = GLib.Variant("s", tok)
                full_vals = params_vals[:-1] + (opts,)
                bus.call_sync(
                    self.PORTAL_BUS, self.PORTAL_PATH, iface, method,
                    GLib.Variant(params_sig, full_vals), None,
                    Gio.DBusCallFlags.NONE, 10000, None,
                )
                # Pump the default GLib context if needed so signals arrive even from worker threads.
                ctx = GLib.MainContext.default()
                deadline = time.monotonic() + timeout
                while not done_ev.is_set() and time.monotonic() < deadline:
                    if not ctx.iteration(False):
                        done_ev.wait(0.05)
            finally:
                bus.signal_unsubscribe(sub_id)
            if not result_box:
                self.refused = method == "Start"
                return None
            code, res = result_box[0]
            if code != 0:
                self.refused = code == 1 or method == "Start"
                LOG.info("Portal %s.%s cancelled/denied (response=%d)", iface, method, code)
                return None
            return res

        try:
            sess_tok = f"aurora_sess_{secrets.token_hex(6)}"
            r1 = _portal_call(
                self.RD_IFACE, "CreateSession", "(a{sv})",
                ({"session_handle_token": GLib.Variant("s", sess_tok)},),
            )
            if not r1 or not r1.get("session_handle"):
                return False
            self.session_handle = str(r1["session_handle"])
            self._closed_sub = bus.signal_subscribe(
                self.PORTAL_BUS, self.SESS_IFACE, "Closed", self.session_handle, None,
                Gio.DBusSignalFlags.NONE, self._on_closed, None,
            )

            # Request keyboard (1) + pointer (2) + touchscreen (4) input injection.
            r2 = _portal_call(
                self.RD_IFACE, "SelectDevices", "(oa{sv})",
                (self.session_handle, {"types": GLib.Variant("u", 1 | 2 | 4)}),
            )
            if r2 is None:
                r2 = _portal_call(
                    self.RD_IFACE, "SelectDevices", "(oa{sv})",
                    (self.session_handle, {"types": GLib.Variant("u", 1 | 2)}),
                )
            if r2 is None:
                self.stop()
                return False

            # Request a VIRTUAL monitor (4) or Monitor|Virtual (1|4) with embedded cursor (2).
            src_types = 4 if self.virtual_only else (1 | 4)
            r3 = _portal_call(
                self.SC_IFACE, "SelectSources", "(oa{sv})",
                (self.session_handle, {
                    "types": GLib.Variant("u", src_types),
                    "cursor_mode": GLib.Variant("u", 2),
                    "multiple": GLib.Variant("b", False),
                }),
            )
            if r3 is None:
                self.stop()
                return False

            r4 = _portal_call(
                self.RD_IFACE, "Start", "(osa{sv})",
                (self.session_handle, "", {}),
            )
            if not r4:
                self.stop()
                return False
            streams = r4.get("streams") or []
            if not streams:
                self.stop()
                return False
            node_id, props = streams[0]
            self.node_id = int(node_id)
            self.granted_devices = int(r4.get("devices") or 0)
            size = props.get("size") if isinstance(props, dict) else None
            if isinstance(size, (tuple, list)) and len(size) == 2:
                self.stream_width, self.stream_height = int(size[0]), int(size[1])
            LOG.info("Portal RemoteDesktop.Start: devices=%#x node=%d props=%s",
                     self.granted_devices, self.node_id, props)

            if not self.open_remote():
                self.stop()
                return False
            self._active = True
            LOG.info("Portal virtual display active: PipeWire node=%d (%dx%d)",
                     self.node_id, self.stream_width, self.stream_height)
            return True
        except Exception as exc:
            LOG.info("Portal virtual display setup failed (%s); falling back", exc)
            self.stop()
            return False

    def open_remote(self) -> bool:
        """A new PipeWire connection for the capture process. Each process needs its own."""
        from gi.repository import Gio, GLib
        if self.bus is None or not self.session_handle:
            return False
        res, fdlist = self.bus.call_with_unix_fd_list_sync(
            self.PORTAL_BUS, self.PORTAL_PATH, self.SC_IFACE, "OpenPipeWireRemote",
            GLib.Variant("(oa{sv})", (self.session_handle, {})),
            None, Gio.DBusCallFlags.NONE, 10000, None, None,
        )
        if fdlist is None:
            return False
        old, self.pw_fd = self.pw_fd, fdlist.get(int(res.unpack()[0]))
        if old is not None:
            os.close(old)
        return True

    def _on_closed(self, *_args) -> None:
        """The user ended the screen share from the desktop."""
        LOG.info("The desktop closed the screen share")
        self._active = False

    def apply_event(self, ev: dict) -> bool:
        """Forward normalized iPad touch/stylus/scroll events via RemoteDesktop portal."""
        if not self._active or self.bus is None or not self.session_handle:
            return False
        try:
            from gi.repository import Gio, GLib
        except Exception:
            return False
        etype = str(ev.get("type", ""))
        w = float(self.stream_width or 1600)
        h = float(self.stream_height or 1000)
        x = max(0.0, min(1.0, _num(ev, "x"))) * w
        y = max(0.0, min(1.0, _num(ev, "y"))) * h
        with self._lock:
            try:
                if etype in ("down", "move", "up"):
                    self.bus.call_sync(
                        self.PORTAL_BUS, self.PORTAL_PATH, self.RD_IFACE,
                        "NotifyPointerMotionAbsolute",
                        GLib.Variant("(oa{sv}udd)", (self.session_handle, {}, self.node_id, x, y)),
                        None, Gio.DBusCallFlags.NONE, 1000, None,
                    )
                    if etype in ("down", "up"):
                        btn = 273 if int(_num(ev, "button")) == 2 else 272  # BTN_RIGHT / BTN_LEFT
                        state = 1 if etype == "down" else 0
                        self.bus.call_sync(
                            self.PORTAL_BUS, self.PORTAL_PATH, self.RD_IFACE,
                            "NotifyPointerButton",
                            GLib.Variant("(oa{sv}iu)", (self.session_handle, {}, btn, state)),
                            None, Gio.DBusCallFlags.NONE, 1000, None,
                        )
                elif etype == "rel":
                    dx = _num(ev, "dx")
                    dy = _num(ev, "dy")
                    if dx or dy:
                        self.bus.call_sync(
                            self.PORTAL_BUS, self.PORTAL_PATH, self.RD_IFACE,
                            "NotifyPointerMotion",
                            GLib.Variant("(oa{sv}dd)", (self.session_handle, {}, dx, dy)),
                            None, Gio.DBusCallFlags.NONE, 1000, None,
                        )
                elif etype == "btn":
                    btn = 273 if int(_num(ev, "button")) == 2 else 272
                    state = 1 if int(_num(ev, "state")) else 0
                    self.bus.call_sync(
                        self.PORTAL_BUS, self.PORTAL_PATH, self.RD_IFACE,
                        "NotifyPointerButton",
                        GLib.Variant("(oa{sv}iu)", (self.session_handle, {}, btn, state)),
                        None, Gio.DBusCallFlags.NONE, 1000, None,
                    )
                elif etype == "wheel":
                    dy = _num(ev, "deltaY")
                    step = 1 if dy > 0 else (-1 if dy < 0 else 0)
                    if step:
                        self.bus.call_sync(
                            self.PORTAL_BUS, self.PORTAL_PATH, self.RD_IFACE,
                            "NotifyPointerAxisDiscrete",
                            GLib.Variant("(oa{sv}ui)", (self.session_handle, {}, 0, step)),
                            None, Gio.DBusCallFlags.NONE, 1000, None,
                        )
                return True
            except Exception as exc:
                LOG.warning("Portal input event %s failed: %s", etype, exc)
                return False

    def stop(self) -> None:
        self._active = False
        if self.bus is not None and self._closed_sub:
            self.bus.signal_unsubscribe(self._closed_sub)
            self._closed_sub = 0
        if self.pw_fd is not None:
            try:
                os.close(self.pw_fd)
            except OSError:
                pass
            self.pw_fd = None
        if self.bus is not None and self.session_handle:
            try:
                from gi.repository import Gio
                self.bus.call_sync(
                    self.PORTAL_BUS, self.session_handle, self.SESS_IFACE, "Close",
                    None, None, Gio.DBusCallFlags.NONE, 2000, None,
                )
            except Exception:
                pass
        self.session_handle = ""
        self.node_id = 0


# ---------------------------------------------------------------- Linux uinput fallback tablet


_UI_SET_EVBIT = 0x40045564
_UI_SET_KEYBIT = 0x40045565
_UI_SET_RELBIT = 0x40045566
_UI_SET_ABSBIT = 0x40045567
_UI_DEV_SETUP = 0x405C5503
_UI_ABS_SETUP = 0x401C5504
_UI_DEV_CREATE = 0x5501
_UI_DEV_DESTROY = 0x5502

_EV_SYN = 0x00
_EV_KEY = 0x01
_EV_REL = 0x02
_EV_ABS = 0x03
_SYN_REPORT = 0x00
_BTN_LEFT = 0x110
_BTN_RIGHT = 0x111
_BTN_TOUCH = 0x14A
_REL_WHEEL = 0x08
_ABS_X = 0x00
_ABS_Y = 0x01
_ABS_PRESSURE = 0x18
_ABS_MAX = 32767


class VirtualTablet:
    """Optional Linux uinput absolute pointer/stylus fallback when portal RemoteDesktop isn't used."""

    def __init__(self, name: str = "Aurora AWDL Wireless Display") -> None:
        self.name = name
        self._fd: Optional[int] = None
        self._lock = threading.Lock()

    @property
    def active(self) -> bool:
        return self._fd is not None

    def open(self) -> bool:
        try:
            fd = os.open("/dev/uinput", os.O_WRONLY | os.O_NONBLOCK)
        except OSError as exc:
            LOG.debug("uinput fallback unavailable (/dev/uinput: %s)", exc)
            return False
        try:
            for ev in (_EV_KEY, _EV_ABS, _EV_REL):
                fcntl.ioctl(fd, _UI_SET_EVBIT, ev)
            for key in (_BTN_LEFT, _BTN_RIGHT, _BTN_TOUCH):
                fcntl.ioctl(fd, _UI_SET_KEYBIT, key)
            fcntl.ioctl(fd, _UI_SET_RELBIT, _REL_WHEEL)
            for axis, mx in ((_ABS_X, _ABS_MAX), (_ABS_Y, _ABS_MAX), (_ABS_PRESSURE, 1024)):
                fcntl.ioctl(fd, _UI_SET_ABSBIT, axis)
                abs_setup = struct.pack("=HHiiiiii", axis, 0, 0, 0, mx, 0, 0, 0)
                fcntl.ioctl(fd, _UI_ABS_SETUP, abs_setup)
            name_bytes = self.name.encode("utf-8")[:79].ljust(80, b"\x00")
            dev_setup = struct.pack("=HHHH80sI", 0x06, 0x1D6B, 0x0104, 1, name_bytes, 0)
            fcntl.ioctl(fd, _UI_DEV_SETUP, dev_setup)
            fcntl.ioctl(fd, _UI_DEV_CREATE)
            self._fd = fd
            return True
        except OSError:
            os.close(fd)
            return False

    def _emit(self, ev_type: int, code: int, value: int) -> None:
        if self._fd is None:
            return
        t = time.time()
        sec = int(t)
        usec = int((t - sec) * 1_000_000)
        os.write(self._fd, struct.pack("=llHHi", sec, usec, ev_type, code, int(value)))

    def apply_event(self, ev: dict) -> bool:
        with self._lock:
            if self._fd is None:
                return False
            etype = str(ev.get("type", ""))
            x = max(0.0, min(1.0, _num(ev, "x")))
            y = max(0.0, min(1.0, _num(ev, "y")))
            pressure = max(0.0, min(1.0, _num(ev, "pressure", 0.5)))
            ax = int(x * _ABS_MAX)
            ay = int(y * _ABS_MAX)
            ap = int(pressure * 1024)
            try:
                if etype in ("down", "move", "up"):
                    self._emit(_EV_ABS, _ABS_X, ax)
                    self._emit(_EV_ABS, _ABS_Y, ay)
                    self._emit(_EV_ABS, _ABS_PRESSURE, ap if etype != "up" else 0)
                    btn = _BTN_RIGHT if int(_num(ev, "button")) == 2 else _BTN_LEFT
                    if etype == "down":
                        self._emit(_EV_KEY, _BTN_TOUCH, 1)
                        self._emit(_EV_KEY, btn, 1)
                    elif etype == "up":
                        self._emit(_EV_KEY, btn, 0)
                        self._emit(_EV_KEY, _BTN_TOUCH, 0)
                    self._emit(_EV_SYN, _SYN_REPORT, 0)
                elif etype == "wheel":
                    dy = _num(ev, "deltaY")
                    step = -1 if dy > 0 else (1 if dy < 0 else 0)
                    if step:
                        self._emit(_EV_REL, _REL_WHEEL, step)
                        self._emit(_EV_SYN, _SYN_REPORT, 0)
                return True
            except OSError:
                return False

    def close(self) -> None:
        with self._lock:
            if self._fd is not None:
                try:
                    fcntl.ioctl(self._fd, _UI_DEV_DESTROY)
                except OSError:
                    pass
                try:
                    os.close(self._fd)
                except OSError:
                    pass
                self._fd = None


# ---------------------------------------------------------------- Frame capture hub


def _make_test_jpeg(width: int = 960, height: int = 600) -> bytes:
    ffmpeg = shutil.which("ffmpeg")
    if ffmpeg:
        try:
            proc = subprocess.run(
                [
                    ffmpeg, "-hide_banner", "-loglevel", "error",
                    "-f", "lavfi",
                    "-i", f"testsrc2=size={width}x{height}:rate=1",
                    "-frames:v", "1", "-f", "mjpeg", "pipe:1",
                ],
                capture_output=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.startswith(b"\xff\xd8"):
                return proc.stdout
        except (OSError, subprocess.SubprocessError):
            pass
    return (
        b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
        b"\xff\xdb\x00C\x00\x08\x06\x06\x07\x06\x05\x08\x07\x07\x07\t\t\x08\n\x0c"
        b"\x14\r\x0c\x0b\x0b\x0c\x19\x12\x13\x0f\x14\x1d\x1a\x1f\x1e\x1d\x1a\x1c"
        b"\x1c $.' \",#\x1c\x1c(7),01444\x1f'9=82<.342\xff\xc0\x00\x0b\x08\x00\x01"
        b"\x00\x01\x01\x01\x11\x00\xff\xc4\x00\x1f\x00\x00\x01\x05\x01\x01\x01\x01"
        b"\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08"
        b"\t\n\x0b\xff\xda\x00\x08\x01\x01\x00\x00?\x00\xfb\xd2\x8a(\x03\xff\xd9"
    )


CAPTURE_RETRIES = 5
MAX_JPEG = 32 * 1024 * 1024


def split_jpegs(stream: BinaryIO) -> Iterator[bytes]:
    """The pictures in a stream of JPEGs, each as soon as its last byte is there."""
    buf = bytearray()
    seen = 0
    # read1: read() would wait for a full block, and the end of a picture for the next one
    while chunk := stream.read1(256 * 1024):
        buf += chunk
        while True:
            if not buf.startswith(b"\xff\xd8"):
                start = buf.find(b"\xff\xd8")
                if start < 0:
                    del buf[:-1]
                    break
                del buf[:start]
                seen = 0
            end = buf.find(b"\xff\xd9", max(2, seen))
            if end < 0:
                seen = len(buf) - 1
                if len(buf) > MAX_JPEG:
                    buf.clear()
                    seen = 0
                break
            yield bytes(buf[:end + 2])
            del buf[:end + 2]
            seen = 0


class FrameHub:
    """Produces JPEG frames from Portal/PipeWire, X11, Spectacle, or test pattern."""

    def __init__(
        self,
        source: str = "auto",
        width: int = 1600,
        height: int = 1000,
        fps: int = 30,
        quality: int = 80,
        pipewire_node: Optional[str] = None,
        portal: Optional[PortalVirtualDisplay] = None,
    ) -> None:
        self.source = source
        self.width = width
        self.height = height
        self.fps = max(1, min(60, fps))
        self.quality = max(20, min(95, quality))
        self.pipewire_node = pipewire_node
        self.portal = portal
        self._cond = threading.Condition()
        self._frame = b""
        self._seq = 0
        self._stop = threading.Event()
        self._proc_lock = threading.Lock()
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._thread: Optional[threading.Thread] = None
        self.active_backend = "none"
        # No more pictures will come
        self.over = False
        # Called from the capture thread when it ended without stop()
        self.on_end: Optional[Callable[[], None]] = None

    def start(self) -> None:
        self._stop.clear()
        self.over = False
        self._thread = threading.Thread(target=self._run, name="display-capture", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        with self._proc_lock:
            self._stop.set()
            proc = self._proc
        self._finish()
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=4.0)
        self._thread = None

    def _finish(self) -> None:
        with self._cond:
            self.over = True
            self._cond.notify_all()

    def latest(self, after_seq: int, timeout: float = 2.0) -> tuple[int, bytes]:
        """The newest picture, after waiting for one newer than `after_seq`. Empty: none yet, or `over`."""
        with self._cond:
            self._cond.wait_for(lambda: self._seq > after_seq or self.over, timeout)
            return self._seq, b"" if self.over else self._frame

    def _publish(self, jpeg: bytes) -> None:
        with self._cond:
            self._frame = jpeg
            self._seq += 1
            self._cond.notify_all()

    def _build_capture_cmd(self) -> tuple[str, Optional[list[str]], tuple[int, ...]]:
        gst = shutil.which("gst-launch-1.0")
        ffmpeg = shutil.which("ffmpeg")
        if self.source == "test":
            if ffmpeg:
                return "ffmpeg-test", [
                    ffmpeg, "-hide_banner", "-loglevel", "error", "-re",
                    "-f", "lavfi",
                    "-i", f"testsrc2=size={self.width}x{self.height}:rate={self.fps}",
                    "-q:v", str(max(2, int((100 - self.quality) / 4))),
                    "-f", "mjpeg", "pipe:1",
                ], ()
            return "static-test", None, ()
        if self.portal is not None and self.portal.active and gst:
            assert self.portal.pw_fd is not None
            return "portal-pipewire", [
                gst, "-q",
                "pipewiresrc", f"fd={self.portal.pw_fd}", f"path={self.portal.node_id}",
                "do-timestamp=true", "keepalive-time=100", "!",
                "videorate", "drop-only=true", f"max-rate={self.fps}", "!",
                "videoconvert", "!",
                "jpegenc", f"quality={self.quality}", "!",
                "fdsink", "fd=1",
            ], (self.portal.pw_fd,)
        if self.source in ("auto", "pipewire") and gst and self.pipewire_node:
            return "gstreamer-pipewire", [
                gst, "-q",
                "pipewiresrc", f"path={self.pipewire_node}", "do-timestamp=true", "!",
                "videoconvert", "!", "videoscale", "!",
                f"video/x-raw,width={self.width},height={self.height},framerate={self.fps}/1", "!",
                "jpegenc", f"quality={self.quality}", "!",
                "fdsink", "fd=1",
            ], ()
        if self.source in ("auto", "x11") and ffmpeg and os.environ.get("DISPLAY"):
            return "ffmpeg-x11", [
                ffmpeg, "-hide_banner", "-loglevel", "error",
                "-f", "x11grab", "-framerate", str(self.fps),
                "-i", os.environ["DISPLAY"],
                "-vf", f"scale={self.width}:{self.height}:force_original_aspect_ratio=decrease",
                "-q:v", str(max(2, int((100 - self.quality) / 4))),
                "-f", "mjpeg", "pipe:1",
            ], ()
        if self.source == "auto" and shutil.which("spectacle"):
            return "spectacle-poll", None, ()
        if ffmpeg:
            return "ffmpeg-test", [
                ffmpeg, "-hide_banner", "-loglevel", "error", "-re",
                "-f", "lavfi",
                "-i", f"testsrc2=size={self.width}x{self.height}:rate={self.fps}",
                "-q:v", str(max(2, int((100 - self.quality) / 4))),
                "-f", "mjpeg", "pipe:1",
            ], ()
        return "static-test", None, ()

    def _run_mjpeg_stream(self, cmd: list[str], pass_fds: tuple[int, ...] = ()) -> bool:
        """Publish what `cmd` writes until it ends. True if there was at least one picture."""
        with self._proc_lock:
            if self._stop.is_set():
                return False
            try:
                proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, pass_fds=pass_fds)
            except OSError as exc:
                LOG.warning("Capture did not start: %s", exc)
                return False
            self._proc = proc
        got_any = False
        try:
            for frame in split_jpegs(proc.stdout):
                got_any = True
                self._publish(frame)
                if self._stop.is_set():
                    break
        finally:
            with self._proc_lock:
                self._proc = None
            proc.kill()
            proc.wait()
            proc.stdout.close()
        return got_any

    def _run_spectacle_loop(self) -> None:
        spectacle = shutil.which("spectacle")
        if not spectacle:
            return
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory(prefix="aurora-disp-") as tmp:
            out_jpg = os.path.join(tmp, "frame.jpg")
            interval = 1.0 / min(self.fps, 10)
            while not self._stop.is_set():
                t0 = time.monotonic()
                try:
                    proc = subprocess.run(
                        [spectacle, "-b", "-n", "-f", "-o", out_jpg],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        timeout=3, check=False,
                    )
                    data = Path(out_jpg).read_bytes() if proc.returncode == 0 else b""
                    if data.startswith(b"\xff\xd8"):
                        self._publish(data)
                except (OSError, subprocess.SubprocessError) as exc:
                    LOG.debug("Screenshot failed: %s", exc)
                dt = time.monotonic() - t0
                if dt < interval:
                    self._stop.wait(interval - dt)

    def _run(self) -> None:
        try:
            self._capture()
        except Exception:
            LOG.exception("Screen capture failed")
        self._finish()
        if not self._stop.is_set() and self.on_end is not None:
            self.on_end()

    def _capture(self) -> None:
        shared = self.portal is not None
        backend, cmd, pass_fds = self._build_capture_cmd()
        self.active_backend = backend
        LOG.info("Wireless display capture backend: %s (%dx%d @ %dfps)",
                 backend, self.width, self.height, self.fps)
        worked, failed = False, 0
        while cmd is not None and not self._stop.is_set():
            if self._run_mjpeg_stream(cmd, pass_fds=pass_fds):
                worked, failed = True, 0
            else:
                failed += 1
            if self._stop.is_set() or failed >= (CAPTURE_RETRIES if worked else 1):
                break
            LOG.info("Capture backend %s ended; starting it again", backend)
            self._stop.wait(1.0)
            if shared:
                # Only what the user agreed to share: when that ends, it ends.
                if not self.portal.active or not self.portal.open_remote():
                    return
                backend, cmd, pass_fds = self._build_capture_cmd()
        if worked or shared or self._stop.is_set():
            return
        if backend == "spectacle-poll":
            self._run_spectacle_loop()
            return
        if cmd is not None:
            LOG.info("Capture backend %s gave no picture; showing a test picture", backend)
        self.active_backend = "static-test"
        base = _make_test_jpeg(min(self.width, 960), min(self.height, 600))
        while not self._stop.is_set():
            self._publish(base)
            self._stop.wait(1.0 / min(self.fps, 5))


# ---------------------------------------------------------------- Zero-install iPad Safari client


_IPAD_CLIENT_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<title>Aurora Display</title>
<style>
  html,body{margin:0;padding:0;width:100%;height:100%;background:#000;overflow:hidden;
            touch-action:none;-webkit-user-select:none;user-select:none;-webkit-touch-callout:none;
            font-family:-apple-system,system-ui,sans-serif;}
  #wrap{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;background:#000;}
  #screen{max-width:100%;max-height:100%;width:100%;height:100%;object-fit:contain;display:block;
          pointer-events:none;-webkit-user-drag:none;-webkit-touch-callout:none;}
  #touchpad{position:fixed;inset:0;z-index:5;touch-action:none;-webkit-touch-callout:none;
            -webkit-user-select:none;user-select:none;}
  #hud{position:fixed;top:12px;right:12px;display:flex;gap:8px;z-index:10;opacity:.9;transition:opacity .3s;}
  #hud.dim{opacity:.16;}
  .btn{background:rgba(28,28,32,.86);color:#fff;border:1px solid rgba(255,255,255,.24);
       border-radius:10px;padding:8px 12px;font-size:13px;backdrop-filter:blur(12px);}
</style>
</head>
<body>
<div id="wrap"><img id="screen" src="/stream.mjpg" draggable="false" alt="Aurora Display"></div>
<div id="touchpad"></div>
<div id="hud">
  <span id="status" class="btn">Extended Display</span>
  <button id="mode" class="btn">Touch: Direct</button>
  <button id="rclick" class="btn">Right Click</button>
  <button id="fs" class="btn">Full Screen</button>
</div>
<script>
const img = document.getElementById('screen');
const pad = document.getElementById('touchpad');
const hud = document.getElementById('hud');
const st = document.getElementById('status');
const modeBtn = document.getElementById('mode');
let hudTimer = null;
let trackpadMode = false;
function wakeHud(){
  hud.classList.remove('dim');
  clearTimeout(hudTimer);
  hudTimer = setTimeout(()=>hud.classList.add('dim'), 3500);
}
wakeHud();
modeBtn.addEventListener('click', e=>{
  e.stopPropagation();
  trackpadMode = !trackpadMode;
  modeBtn.textContent = trackpadMode ? 'Touch: Trackpad' : 'Touch: Direct';
  wakeHud();
});
document.getElementById('rclick').addEventListener('click', e=>{
  e.stopPropagation();
  enqueue({type:'btn', button:2, state:1});
  enqueue({type:'btn', button:2, state:0});
  wakeHud();
});
document.getElementById('fs').addEventListener('click', e=>{
  e.stopPropagation();
  if (!document.fullscreenElement && document.documentElement.requestFullscreen) {
    document.documentElement.requestFullscreen().catch(()=>{});
  } else if (document.exitFullscreen) {
    document.exitFullscreen().catch(()=>{});
  }
});

// Compute exact rendered content rectangle inside object-fit:contain <img>.
function contentRect(){
  const r = img.getBoundingClientRect();
  const nw = img.naturalWidth || 1600, nh = img.naturalHeight || 1000;
  const scale = Math.min(r.width / nw, r.height / nh);
  const w = nw * scale, h = nh * scale;
  return {left: r.left + (r.width - w) / 2, top: r.top + (r.height - h) / 2, width: Math.max(1, w), height: Math.max(1, h)};
}
function normPos(cx, cy){
  const r = contentRect();
  return {x: Math.max(0, Math.min(1, (cx - r.left) / r.width)),
          y: Math.max(0, Math.min(1, (cy - r.top) / r.height))};
}

// Strictly ordered async queue so down/move/up never reorder or drop on iPadOS Safari.
// What piles up during one round trip goes out together in the next one.
const queue = [];
let flushing = false;
function enqueue(payload){
  if (payload.type === 'move' && queue.length && queue[queue.length - 1].type === 'move') {
    queue[queue.length - 1] = payload;
  } else if (payload.type === 'rel' && queue.length && queue[queue.length - 1].type === 'rel') {
    queue[queue.length - 1].dx += payload.dx;
    queue[queue.length - 1].dy += payload.dy;
  } else {
    queue.push(payload);
  }
  if (!flushing) flushQueue();
}
async function flushQueue(){
  flushing = true;
  while (queue.length) {
    const events = queue.splice(0, 256);
    try {
      await fetch('/input', {method:'POST', headers:{'Content-Type':'application/json'},
                             body: JSON.stringify(events), credentials:'same-origin'});
    } catch (_) {}
  }
  flushing = false;
}

// Prevent iPadOS Safari image-drag / rubber-band scroll on the touch surface.
pad.addEventListener('touchstart', e=>{ e.preventDefault(); }, {passive:false});
pad.addEventListener('touchmove', e=>{ e.preventDefault(); }, {passive:false});
pad.addEventListener('contextmenu', e=>{ e.preventDefault(); });

const activePts = new Map();
let primaryId = null;
let dragDown = false;
let tpLast = null;
let tpMoved = false;
let twoFingerY = null;

pad.addEventListener('pointerdown', e=>{
  e.preventDefault();
  wakeHud();
  try { pad.setPointerCapture(e.pointerId); } catch (_) {}
  activePts.set(e.pointerId, {x: e.clientX, y: e.clientY});
  if (activePts.size === 2) {
    // Two-finger gesture: release any single-finger drag and track vertical scroll.
    if (dragDown) {
      // Where the first finger is, not the second one
      const first = activePts.get(primaryId) || {x: e.clientX, y: e.clientY};
      const p = normPos(first.x, first.y);
      enqueue(trackpadMode ? {type:'btn', button:0, state:0} : {type:'up', x:p.x, y:p.y, button:0});
      dragDown = false;
    }
    const pts = Array.from(activePts.values());
    twoFingerY = (pts[0].y + pts[1].y) / 2;
    return;
  }
  if (primaryId !== null) return;
  primaryId = e.pointerId;
  if (trackpadMode) {
    tpLast = {x: e.clientX, y: e.clientY};
    tpMoved = false;
  } else {
    const p = normPos(e.clientX, e.clientY);
    dragDown = true;
    enqueue({type:'down', x:p.x, y:p.y, pressure:e.pressure||0.5, button:e.button||0, pointerType:e.pointerType});
  }
});

pad.addEventListener('pointermove', e=>{
  e.preventDefault();
  if (activePts.has(e.pointerId)) activePts.set(e.pointerId, {x: e.clientX, y: e.clientY});
  if (activePts.size === 2 && twoFingerY !== null) {
    const pts = Array.from(activePts.values());
    const avgY = (pts[0].y + pts[1].y) / 2;
    const dy = avgY - twoFingerY;
    if (Math.abs(dy) >= 18) {
      enqueue({type:'wheel', deltaY: dy > 0 ? -1 : 1});
      twoFingerY = avgY;
    }
    return;
  }
  if (e.pointerId !== primaryId && e.pointerType !== 'pen') return;
  if (trackpadMode) {
    if (!tpLast) return;
    const dx = (e.clientX - tpLast.x) * 1.6;
    const dy = (e.clientY - tpLast.y) * 1.6;
    if (Math.abs(dx) + Math.abs(dy) > 1.5) tpMoved = true;
    tpLast = {x: e.clientX, y: e.clientY};
    enqueue({type:'rel', dx, dy});
  } else {
    if (!dragDown && e.pointerType !== 'pen') return;
    const p = normPos(e.clientX, e.clientY);
    enqueue({type:'move', x:p.x, y:p.y, pressure:e.pressure||0.5, button:e.button||0, pointerType:e.pointerType});
  }
});

function endPointer(e){
  activePts.delete(e.pointerId);
  if (activePts.size < 2) twoFingerY = null;
  if (e.pointerId !== primaryId) return;
  primaryId = null;
  if (trackpadMode) {
    if (!tpMoved) {
      enqueue({type:'btn', button:0, state:1});
      enqueue({type:'btn', button:0, state:0});
    }
    tpLast = null;
  } else if (dragDown) {
    dragDown = false;
    const p = normPos(e.clientX, e.clientY);
    enqueue({type:'up', x:p.x, y:p.y, pressure:0, button:e.button||0, pointerType:e.pointerType});
  }
}
pad.addEventListener('pointerup', endPointer);
pad.addEventListener('pointercancel', endPointer);
pad.addEventListener('wheel', e=>{
  e.preventDefault();
  enqueue({type:'wheel', deltaY:e.deltaY});
}, {passive:false});
// Browsers do not say when a picture stream stopped, so ask the server now and then.
let lost = false;
let checking = false;
function restream(){ img.src = '/stream.mjpg?t=' + Date.now(); }
async function check(){
  if (checking || document.hidden) return;
  checking = true;
  const ctl = new AbortController();
  const timer = setTimeout(()=>ctl.abort(), 6000);
  try {
    const r = await fetch('/info', {credentials:'same-origin', cache:'no-store', signal: ctl.signal});
    const info = r.ok ? await r.json() : {over: true};
    if (info.over) {
      lost = true;
      st.textContent = 'Display ended';
    } else {
      if (lost) restream();
      lost = false;
      st.textContent = 'Extended Display';
    }
  } catch (_) {
    lost = true;
    st.textContent = 'Reconnecting…';
  }
  clearTimeout(timer);
  checking = false;
}
setInterval(check, 4000);
img.addEventListener('error', ()=>{ lost = true; setTimeout(check, 1000); });
document.addEventListener('visibilitychange', ()=>{ if (!document.hidden) { lost = true; check(); } });
</script>
</body>
</html>
"""


def _lan_ipv4() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 80))
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


class DisplayServer:
    """Secure Wireless Second Display server over AWDL & LAN with KWin virtual display support."""

    def __init__(
        self,
        ifname: str = "awdl0",
        name: Optional[str] = None,
        port: int = DISPLAY_DEFAULT_PORT,
        source: str = "auto",
        width: int = 1600,
        height: int = 1000,
        fps: int = 30,
        quality: int = 80,
        pipewire_node: Optional[str] = None,
        enable_input: bool = True,
        require_auth: bool = True,
        on_input: Optional[Callable[[dict], None]] = None,
        on_end: Optional[Callable[[], None]] = None,
    ) -> None:
        """`on_end` is called from another thread when the picture ended by itself, for example because
        the user stopped the screen share from the desktop."""
        self.ifname = ifname
        self.name = name or socket.gethostname()
        self.port = port
        self.source = source
        self.enable_input = enable_input
        self.require_auth = require_auth
        self.on_input = on_input
        self.pair_token = secrets.token_urlsafe(24)
        self.session_cookie = secrets.token_urlsafe(32)
        self._paired = False
        self._auth_lock = threading.Lock()
        self.portal: Optional[PortalVirtualDisplay] = None
        self.tablet = VirtualTablet()
        self.hub = FrameHub(source=source, width=width, height=height, fps=fps,
                            quality=quality, pipewire_node=pipewire_node)
        self.hub.on_end = on_end
        self._stopped = False
        self._httpd: Optional[LocalHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._mdns: Optional[LinkLocalMdns] = None
        self.actual_port = port
        self.urls: list[str] = []

    def start(self) -> list[str]:
        """The addresses to open on the other device. Raises RuntimeError or OSError, with nothing left
        running, when there is no display to show."""
        try:
            return self._start()
        except BaseException:
            self.stop()
            raise

    def _share_screen(self) -> None:
        if self.source not in ("auto", "portal"):
            return
        portal = PortalVirtualDisplay(virtual_only=True)
        if portal.start(timeout=30.0):
            self.portal = portal
            self.hub.portal = portal
        elif portal.refused:
            # Never go on with another way to take the picture: that would show the real screen.
            raise RuntimeError("Screen sharing was not allowed")
        elif self.source == "portal":
            raise RuntimeError("This desktop has no screen sharing portal with virtual monitors")

    def _start(self) -> list[str]:
        hub = self.hub
        tablet = self.tablet
        on_input = self.on_input
        server_name = self.name
        require_auth = self.require_auth
        pair_token = self.pair_token
        session_cookie = self.session_cookie
        auth_lock = self._auth_lock
        srv_ref = self

        class _DisplayHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = CLIENT_TIMEOUT
            disable_nagle_algorithm = True

            def log_message(self, fmt: str, *args) -> None:
                LOG.debug("DisplayHTTP %s: " + fmt, self.address_string(), *args)

            def _is_authed(self) -> bool:
                if srv_ref._stopped:
                    return False
                if not require_auth:
                    return True
                raw = self.headers.get("Cookie", "")
                if not raw:
                    return False
                jar = SimpleCookie()
                try:
                    jar.load(raw)
                except Exception:
                    return False
                morsel = jar.get("aurora_disp")
                return bool(morsel and hmac.compare_digest(morsel.value.encode(), session_cookie.encode()))

            def _stream(self) -> None:
                sock = self.connection
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NOTSENT_LOWAT, STREAM_UNSENT)
                except OSError:
                    pass
                self.close_connection = True
                self.send_response(200)
                self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
                self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=auroraframe")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"--auroraframe\r\n")
                seq = 0
                while not hub.over:
                    if not select.select([], [sock], [], CLIENT_TIMEOUT)[1]:
                        return
                    seq, frame = hub.latest(seq, timeout=2.0)
                    if not frame:
                        continue
                    # With the boundary behind it, or the browser holds the picture back until the next one
                    self.wfile.write(b"".join((
                        b"Content-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n" % len(frame),
                        frame, b"\r\n--auroraframe\r\n")))

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/pair/"):
                    tok = self.path[len("/pair/"):].split("?", 1)[0]
                    if srv_ref._stopped or not hmac.compare_digest(tok.encode(), pair_token.encode()):
                        self.send_error(403, "Invalid pairing token")
                        return
                    with auth_lock:
                        if srv_ref._paired and not self._is_authed():
                            self.send_error(403, "Display session already paired to another device")
                            return
                        srv_ref._paired = True
                    self.send_response(302)
                    self.send_header("Set-Cookie", f"aurora_disp={session_cookie}; Path=/; HttpOnly; SameSite=Strict")
                    self.send_header("Location", "/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                if not self._is_authed():
                    self.send_error(403, "Pairing token required")
                    return

                if self.path == "/" or self.path.startswith("/?"):
                    body = _IPAD_CLIENT_HTML.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/info":
                    portal = srv_ref.portal
                    body = json.dumps({
                        "name": server_name,
                        "width": portal.stream_width if portal else hub.width,
                        "height": portal.stream_height if portal else hub.height,
                        "fps": hub.fps,
                        "backend": hub.active_backend,
                        "input": bool((portal and portal.active) or tablet.active),
                        "paired": srv_ref._paired,
                        "over": hub.over,
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/stream.mjpg"):
                    try:
                        self._stream()
                    except OSError:
                        pass
                    return
                self.send_error(404)

            def do_POST(self) -> None:  # noqa: N802
                if not self._is_authed():
                    self.send_error(403, "Pairing token required")
                    return
                if self.path == "/input":
                    try:
                        size = int(self.headers.get("Content-Length") or 0)
                    except ValueError:
                        size = -1
                    if not 0 <= size <= MAX_INPUT_BODY:
                        self.close_connection = True
                        self.send_error(413 if size > 0 else 400)
                        return
                    try:
                        events = json.loads(self.rfile.read(size) or b"[]")
                    except (ValueError, RecursionError):
                        self.send_error(400)
                        return
                    if isinstance(events, dict):
                        events = [events]
                    if not isinstance(events, list) or len(events) > MAX_INPUT_EVENTS:
                        self.send_error(400)
                        return
                    portal = srv_ref.portal
                    for ev in events:
                        if not isinstance(ev, dict):
                            continue
                        if on_input is not None:
                            on_input(ev)
                        if portal is None:
                            tablet.apply_event(ev)
                        elif not portal.active or not portal.apply_event(ev):
                            break
                    self.send_response(204)
                    self.end_headers()
                    return
                self.send_error(404)

        class _DualStackServer(LocalHTTPServer):
            address_family = socket.AF_INET6
            daemon_threads = True
            allow_reuse_address = True

            def handle_error(self, request, client_address) -> None:
                import sys
                exc = sys.exc_info()[1]
                if isinstance(exc, (BrokenPipeError, ConnectionResetError, TimeoutError)):
                    return
                super().handle_error(request, client_address)

            def server_bind(self) -> None:
                try:
                    self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                except OSError:
                    pass
                super().server_bind()

        # The port first: a prompt for a display that then cannot start would be pointless.
        try:
            self._httpd = _DualStackServer(("::", self.port), _DisplayHandler)
        except OSError as exc:
            if self.port == 0 or exc.errno != errno.EADDRINUSE:
                raise
            LOG.info("Port %d is taken; using another one", self.port)
            self._httpd = _DualStackServer(("::", 0), _DisplayHandler)
        self.actual_port = int(self._httpd.server_address[1])
        self._share_screen()
        if self.enable_input and self.portal is None:
            tablet.open()
        hub.start()
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, kwargs={"poll_interval": 0.2},
            name="display-http", daemon=True,
        )
        self._thread.start()

        suffix = f"/pair/{self.pair_token}" if self.require_auth else "/"
        self.urls = []
        lan = _lan_ipv4()
        if lan:
            self.urls.append(f"http://{lan}:{self.actual_port}{suffix}")
        info = get_interface_info(self.ifname)
        if info is not None:
            if not info.ipv6_link_local and hasattr(os, "geteuid") and os.geteuid() == 0:
                info = ensure_interface_up(self.ifname) or info
            if info.ipv6_link_local:
                self.urls.append(f"http://[{info.ipv6_link_local}]:{self.actual_port}{suffix}")
            try:
                self._mdns = LinkLocalMdns(
                    ifname=info.name,
                    host_label=dns_label(self.name),
                    ipv6=info.ipv6_link_local,
                    on_source=lambda ip: ensure_peer_neighbor(info.name, ip, register=False),
                )
                self._mdns.register_service(
                    DISPLAY_SERVICE,
                    self.name,
                    self.actual_port,
                    txt={"w": str(self.hub.width), "h": str(self.hub.height),
                         "fps": str(self.hub.fps), "v": "1", "auth": "1"},
                    ipv4=lan or None,
                )
                self._mdns.start()
            except OSError as exc:
                LOG.debug("Display mDNS on %s unavailable: %s", self.ifname, exc)
                self._mdns = None
        if not self.urls:
            self.urls.append(f"http://127.0.0.1:{self.actual_port}{suffix}")
        return list(self.urls)

    def stop(self) -> None:
        self._stopped = True
        self.hub.stop()  # ends the streams too
        if self._mdns is not None:
            self._mdns.stop()
            self._mdns = None
        if self._httpd is not None:
            if self._thread is not None:  # shutdown() waits for ever if it never served
                self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        self.tablet.close()
        if self.portal is not None:
            self.portal.stop()
            self.portal = None
