# SPDX-License-Identifier: GPL-2.0-only
"""The shared clipboard of one desktop session.

This holds the one connection to the desktop's clipboard and what shares it with other devices, keeps
the settings, and starts again after the desktop did. The window owns one of these; without the window,
`aurora-awdl clipboard run` does. Nothing here blocks its caller: the work is on a thread of its own.
"""

from __future__ import annotations

import fcntl
import json
import logging
import os
from pathlib import Path
import queue
import threading
import time
from typing import Callable, Mapping, Optional, Sequence

from . import appleclip
from .clipcopy import ClipError
from .clipdata import files_content
from .clipshare import ClipShare
from .wlclip import ClipboardError, Content, Selection, WaylandClipboard, text_content

LOG = logging.getLogger(__name__)

RECONNECT = (1.0, 2.0, 5.0, 15.0, 60.0)


def _dir(variable: str, default: Path) -> Path:
    value = os.environ.get(variable) or ""
    return (Path(value) if os.path.isabs(value) else default) / "aurora-awdl"


def config_dir() -> Path:
    return _dir("XDG_CONFIG_HOME", Path.home() / ".config") / "clipboard"


def cache_dir() -> Path:
    return _dir("XDG_CACHE_HOME", Path.home() / ".cache") / "clipboard"


def runtime_dir() -> Path:
    return _dir("XDG_RUNTIME_DIR", Path(f"/run/user/{os.getuid()}"))


class Settings:
    """A small JSON file. Anything unreadable in it counts as not set."""

    DEFAULTS = {"on": True}

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._data = dict(self.DEFAULTS)
        try:
            read = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            read = {}
        if isinstance(read, dict):
            self._data.update({k: v for k, v in read.items()
                               if k in self.DEFAULTS and type(v) is type(self.DEFAULTS[k])})

    def __getitem__(self, key: str):
        with self._lock:
            return self._data[key]

    def __setitem__(self, key: str, value) -> None:
        with self._lock:
            self._data[key] = value
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.write_text(json.dumps(self._data, indent=1), encoding="utf-8")
            os.replace(tmp, self.path)


class ClipboardService:
    """on_copy(device, what) after something from another device was put on the clipboard;
    on_notice(text) is for the user; on_state() when state() changed. on_pair(name, kind, digits) asks for
    pair_answer(); on_pair_end(name or "", why). All come from other threads."""

    def __init__(self, on_copy: Optional[Callable[[str, str], None]] = None,
                 on_notice: Optional[Callable[[str], None]] = None,
                 on_state: Optional[Callable[[], None]] = None,
                 config: Optional[Path] = None, cache: Optional[Path] = None, runtime: Optional[Path] = None,
                 clip: Optional[WaylandClipboard] = None, apple: Optional[appleclip.AppleClipboard] = None,
                 share: Optional[ClipShare] = None, on_pair: Optional[Callable[[str, str, str], None]] = None,
                 on_pair_end: Optional[Callable[[str, str], None]] = None) -> None:
        self.config, self.cache = config or config_dir(), cache or cache_dir()
        self.runtime = runtime or runtime_dir()
        self.on_copy, self.on_state, self.on_pair_end = on_copy, on_state, on_pair_end
        self.settings = Settings(self.config / "settings.json")
        self.clip = clip or WaylandClipboard()
        self.clip.on_change, self.clip.on_lost = self._changed, self._lost
        self.apple_dir = self.config / "apple"
        self.apple = apple or appleclip.AppleClipboard(self.apple_dir, self.clip, self.cache / "apple")
        self.apple.on_notice, self.apple.on_state = on_notice, self._tell
        self.share = share or ClipShare(self.config / "paired", self.clip, self.runtime / "pasted")
        self.share.on_notice, self.share.on_state = on_notice, self._tell
        self.share.on_pair, self.share.on_pair_end = on_pair, self._pair_ended
        # What one of the two brought is newer than anything the other one knows of
        self.apple.on_copy = lambda who, what: self._copied(self.share, who, what)
        self.share.on_copy = lambda who, what: self._copied(self.apple, who, what)
        self._jobs: queue.SimpleQueue = queue.SimpleQueue()
        self._worker: Optional[threading.Thread] = None
        self._lock_fd = -1
        self._fails = 0
        self._retry_at = 0.0
        self._error = ""
        self._locked = False

    # ------------------------------------------------------------- control

    def start(self) -> None:
        if self._worker is None:
            self._worker = threading.Thread(target=self._work, name="clip-service", daemon=True)
            self._worker.start()
            self._jobs.put(self._connect)

    def stop(self, wait: float = 10.0) -> None:
        """Ends everything; what we had put on the clipboard is gone from it then."""
        worker, self._worker = self._worker, None
        if worker is None:
            return
        self._jobs.put(None)
        worker.join(wait)

    def set_on(self, on: bool) -> None:
        self.settings["on"] = bool(on)
        self._jobs.put(self._apply)

    def pause(self, locked: bool) -> None:
        """While the screen is locked nobody pastes, and the devices need not be asked."""
        self._locked = locked
        self._jobs.put(lambda: self.apple.pause(locked))

    def hint(self) -> None:
        """Bluetooth heard that something was copied on a device nearby."""
        if self.settings["on"]:
            self._jobs.put(self.apple.hint)

    def import_identity(self, source: Path, done: Callable[[str, str], None]) -> None:
        """done(what works now, "") or done("", why it did not work), from another thread."""
        def job() -> None:
            try:
                what = appleclip.import_identity(source, self.apple_dir)
            except (OSError, ValueError) as exc:
                done("", str(exc))
                return
            self._apply()
            done(what, "")
        self._jobs.put(job)

    def forget_identity(self) -> None:
        def job() -> None:
            self.apple.stop()
            appleclip.forget_identity(self.apple_dir)
            self._apply()
        self._jobs.put(job)

    def open_pairing(self, seconds: float = 600.0) -> None:
        """Let a device pair. It is found, and may ask, until then or until close_pairing()."""
        def job() -> None:
            if not self.clip.connected:
                self._pair_ended(None, self._error or "The clipboard is not there")
                return
            self.settings["on"] = True
            self._apply()
            try:
                self.share.open_pairing(seconds)
            except (ClipError, OSError) as exc:
                self._pair_ended(None, str(exc))
        self._jobs.put(job)

    def close_pairing(self) -> None:
        self._jobs.put(self.share.close_pairing)

    def pair_answer(self, same: bool) -> None:
        self.share.answer(same)

    def _pair_ended(self, dev: Optional[dict], why: str) -> None:
        if self.on_pair_end is not None:
            self.on_pair_end(dev["name"] if dev else "", why)

    def remove_device(self, ident: str) -> None:
        self._jobs.put(lambda: self.share.remove(ident))

    # --------------------------------------------------------------- state

    def state(self) -> dict:
        """on: the switch; error: why nothing can work; apple: whether there is an identity; paired: the
        devices that share both ways."""
        setup = (self.apple_dir / appleclip.IDENTITY_FILES[0]).is_file()
        on, paired = self.settings["on"], self.share.devices()
        here = [d["name"] for d in paired if d["online"]]
        if self._error:
            line = self._error
        elif not on:
            line = "Off"
        elif self.share.error:
            line = self.share.error
        elif here:
            line = "With " + ", ".join(here) + (f". {self.apple.status()}" if setup else "")
        elif setup:
            line = self.apple.status()
        else:
            line = "No device in reach" if paired else "No devices yet"
        return {"on": on, "error": self._error, "status": line, "apple": setup, "paired": paired,
                "devices": self.apple.devices() if on else []}

    def _tell(self) -> None:
        if self.on_state is not None:
            self.on_state()

    # ------------------------------------------------------- the clipboard

    @property
    def connected(self) -> bool:
        return self.clip.connected and not self._error

    def copy(self, content: Mapping[str, Content]) -> bool:
        """Put something on the clipboard here. False if that has to be done another way."""
        if not self.clip.connected:
            return False
        try:
            self.clip.offer(content)
        except ClipboardError as exc:
            LOG.debug("cannot set the clipboard: %s", exc)
            return False
        self.apple.note_local()
        self.share.note_local()
        return True

    def copy_text(self, text: str) -> bool:
        return self.copy(text_content(text))

    def copy_files(self, paths: Sequence[Path]) -> bool:
        return self.copy(files_content(list(paths), text=True))

    def _changed(self, sel: Selection) -> None:
        self.apple.local_change(sel)
        self.share.local_change(sel)

    def _copied(self, other, who: str, what: str) -> None:
        other.note_local()
        if self.on_copy is not None:
            self.on_copy(who, what)

    def _lost(self) -> None:
        self._jobs.put(self._disconnected)

    # -------------------------------------------------------------- worker

    def _work(self) -> None:
        while True:
            wait = max(0.0, self._retry_at - time.monotonic()) if self._retry_at else None
            try:
                job = self._jobs.get(timeout=wait)
            except queue.Empty:
                job = self._connect
            if job is None:
                break
            try:
                job()
            except Exception:
                LOG.exception("the shared clipboard")
        self.apple.stop()
        self.share.stop()
        self.clip.stop()
        self._release()

    def _connect(self) -> None:
        self._retry_at = 0.0
        if self.clip.connected:
            return
        if not self._claim():
            self._set_error("Already running in another window or program")
        elif self.clip.start():
            self._fails = 0
            self._set_error("")
            self._apply()
            return
        else:
            self._set_error(self.clip.why)
        self._retry_at = time.monotonic() + RECONNECT[min(self._fails, len(RECONNECT) - 1)]
        self._fails += 1

    def _disconnected(self) -> None:
        self.apple.stop()
        self.share.stop()
        self._set_error("The desktop's clipboard went away")
        self._retry_at = time.monotonic() + RECONNECT[0]

    def _apply(self) -> None:
        """Run what the settings say."""
        if self.settings["on"] and self.clip.connected:
            self.apple.start()
            self.apple.pause(self._locked)
            self.share.start()
        else:
            self.apple.stop()
            self.share.stop()
        self._tell()

    def _set_error(self, text: str) -> None:
        if text != self._error:
            self._error = text
            self._tell()

    def _claim(self) -> bool:
        """Two of us would each fetch and offer the same things."""
        if self._lock_fd >= 0:
            return True
        self.runtime.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.runtime / "clipboard.lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return False
        self._lock_fd = fd
        return True

    def _release(self) -> None:
        if self._lock_fd >= 0:
            os.close(self._lock_fd)
            self._lock_fd = -1


class LockWatch:
    """on_locked(bool) when the screen of this session is locked and unlocked. Needs a GLib main loop."""

    BUS, SESSION = "org.freedesktop.login1", "/org/freedesktop/login1/session/auto"
    IFACE = "org.freedesktop.login1.Session"

    def __init__(self, on_locked: Callable[[bool], None]) -> None:
        self.on_locked = on_locked
        self._bus = None
        self._sub = 0
        self._locked = False

    def start(self) -> None:
        from gi.repository import Gio, GLib
        self._Gio, self._GLib = Gio, GLib
        try:
            self._bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
        except GLib.Error as exc:
            LOG.debug("no system bus: %s", exc.message)
            return
        self._sub = self._bus.signal_subscribe(
            self.BUS, "org.freedesktop.DBus.Properties", "PropertiesChanged", None, self.IFACE,
            Gio.DBusSignalFlags.NONE, lambda *_: self._ask())
        self._ask()

    def stop(self) -> None:
        if self._bus is not None and self._sub:
            self._bus.signal_unsubscribe(self._sub)
            self._sub = 0

    def _ask(self) -> None:
        def done(bus, res) -> None:
            try:
                locked = bool(bus.call_finish(res).unpack()[0])
            except self._GLib.Error as exc:
                LOG.debug("is the screen locked? %s", exc.message)
                return
            if locked != self._locked:
                self._locked = locked
                self.on_locked(locked)

        assert self._bus is not None
        self._bus.call(self.BUS, self.SESSION, "org.freedesktop.DBus.Properties", "Get",
                       self._GLib.Variant("(ss)", (self.IFACE, "LockedHint")), None,
                       self._Gio.DBusCallFlags.NONE, 5000, None, done)
