# SPDX-License-Identifier: GPL-2.0-only
"""The Wayland clipboard for a program without a window.

A normal Wayland client may read and set the clipboard only while its window has the keyboard focus. The
data-control protocol (ext_data_control_v1, and zwlr_data_control_v1 before it) is the one for clipboard
managers: it says when the clipboard changes, so nothing has to poll, and it lets us offer content that
is made only when somebody pastes it.

Only what is needed of the Wayland wire format is here, so there is no library to install. The two
protocols have the same requests and events, in the same order.
"""

from __future__ import annotations

import array
from collections import deque
from dataclasses import dataclass, field
import logging
import os
import secrets
import select
import socket
import struct
import threading
import time
from typing import Callable, Mapping, Optional, Union

LOG = logging.getLogger(__name__)

MANAGERS = ("ext_data_control_manager_v1", "zwlr_data_control_manager_v1")
# Password managers mark what they copy with this type and the content "secret"
SECRET_MIME = "x-kde-passwordManagerHint"
# On everything we put on the clipboard, so that we know it again when the compositor reports it
OWN_MIME = "application/x-aurora-clip"
TEXT_MIMES = ("text/plain;charset=utf-8", "text/plain", "UTF8_STRING", "TEXT", "STRING")

MAX_READ = 256 * 1024 * 1024
MAX_MIMES = 64  # of one offer; a program that offers more is broken

# What to paste: the bytes, or what makes them when they are asked for
Content = Union[bytes, Callable[[], bytes]]


class ClipboardError(Exception):
    pass


@dataclass
class Selection:
    """What is on the clipboard: the types it can be had in. An empty one: nothing."""

    id: int
    mimes: tuple[str, ...] = ()
    serial: int = 0

    def pick(self, *wanted: str) -> str:
        """The first of the wanted types that is there, or ""."""
        return next((m for m in wanted if m in self.mimes), "")

    @property
    def token(self) -> str:
        """The token of what one of our own programs put there, or ""."""
        for m in self.mimes:
            if m.startswith(OWN_MIME + ";id="):
                return m.split("=", 1)[1]
        return ""


@dataclass
class _Source:
    content: dict[str, Content]
    token: str
    on_gone: Optional[Callable[[], None]] = None


@dataclass
class _Offer:
    mimes: list[str] = field(default_factory=list)


def _string(text: str) -> bytes:
    raw = text.encode("utf-8") + b"\0"
    return struct.pack("=I", len(raw)) + raw + b"\0" * (-len(raw) % 4)


class _Args:
    """The arguments of one event."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def uint(self) -> int:
        (v,) = struct.unpack_from("=I", self.data, self.pos)
        self.pos += 4
        return v

    def string(self) -> str:
        n = self.uint()
        raw = self.data[self.pos:self.pos + max(0, n - 1)]
        self.pos += n + (-n % 4)
        return raw.decode("utf-8", "replace")


def socket_path() -> str:
    name = os.environ.get("WAYLAND_DISPLAY") or "wayland-0"
    if os.path.isabs(name):
        return name
    return os.path.join(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}", name)


class WaylandClipboard:
    """One connection to the compositor.

    on_change(selection) runs on a thread of its own, so it may read the content; while it does, newer
    changes wait and only the last of them is reported. on_lost() runs once if the connection breaks.
    """

    def __init__(self, on_change: Optional[Callable[[Selection], None]] = None,
                 on_lost: Optional[Callable[[], None]] = None) -> None:
        self.on_change = on_change
        self.on_lost = on_lost
        self.why = ""  # why start() did not work, for the user
        self._sock: Optional[socket.socket] = None
        self._lock = threading.RLock()  # the connection, the ids and the maps below
        self._synced = threading.Event()
        self._changed = threading.Condition()
        self._running = False
        self._serial = 0
        self._reset()

    def _reset(self) -> None:
        """A new connection has nothing of the last one's."""
        self._kinds: dict[int, str] = {}
        self._free: list[int] = []
        self._next = 2
        self._globals: dict[str, tuple[int, int]] = {}
        self._offers: dict[int, _Offer] = {}
        self._sources: dict[int, _Source] = {}
        self._manager = self._device = 0
        self._selection = Selection(0)
        self._primary = 0
        self._news: Optional[Selection] = None
        self._ready = False

    # ------------------------------------------------------- connection

    def start(self, timeout: float = 5.0) -> bool:
        """Connect. False if there is no Wayland session or it does not have the protocol."""
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(socket_path())
        except OSError as exc:
            sock.close()
            LOG.debug("no Wayland session: %s", exc)
            self.why = "No Wayland desktop to share the clipboard of"
            return False
        self._reset()
        self._sock, self._running, self.why = sock, True, "The desktop does not answer"
        threading.Thread(target=self._read_loop, name="clip-wayland", daemon=True).start()
        with self._lock:
            registry = self._new("registry")
            self._send(1, 1, struct.pack("=I", registry))
        if not self._roundtrip(timeout):
            self.stop()
            return False
        manager = next((m for m in MANAGERS if m in self._globals), "")
        if not manager or "wl_seat" not in self._globals:
            LOG.info("This desktop has no clipboard protocol for background programs")
            self.why = "This desktop does not let background programs use the clipboard"
            self.stop()
            return False
        with self._lock:
            seat = self._bind(registry, "wl_seat", 1)
            self._manager = self._bind(registry, manager, 1)
            self._device = self._new("device")
            self._send(self._manager, 1, struct.pack("=II", self._device, seat))
        if not self._roundtrip(timeout):
            self.stop()
            return False
        threading.Thread(target=self._report_loop, args=(sock,), name="clip-change", daemon=True).start()
        self._ready, self.why = True, ""
        return True

    def stop(self) -> None:
        """Disconnect. What we had put on the clipboard is gone from it then."""
        with self._lock:
            sock, self._sock = self._sock, None
            self._running = self._ready = False
            self._sources.clear()
            self._offers.clear()
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        self._synced.set()
        with self._changed:
            self._changed.notify_all()

    @property
    def connected(self) -> bool:
        return self._ready

    def _new(self, kind: str) -> int:
        oid = self._free.pop() if self._free else self._next
        if oid == self._next:
            self._next += 1
        self._kinds[oid] = kind
        return oid

    def _bind(self, registry: int, name: str, version: int) -> int:
        number, _offered = self._globals[name]
        oid = self._new("manager" if name in MANAGERS else "seat")
        self._send(registry, 0, struct.pack("=I", number) + _string(name) + struct.pack("=II", version, oid))
        return oid

    def _send(self, oid: int, opcode: int, args: bytes = b"", fd: int = -1) -> None:
        msg = struct.pack("=II", oid, (8 + len(args)) << 16 | opcode) + args
        with self._lock:
            if self._sock is None:
                raise ClipboardError("not connected to the desktop")
            anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))] if fd >= 0 else []
            try:
                sent = self._sock.sendmsg([msg], anc)
                if sent < len(msg):
                    self._sock.sendall(msg[sent:])
            except OSError as exc:
                raise ClipboardError(f"the desktop does not answer: {exc}") from exc

    def _roundtrip(self, timeout: float) -> bool:
        """Until the compositor has handled all we sent before."""
        self._synced.clear()
        with self._lock:
            if self._sock is None:
                return False
            self._send(1, 0, struct.pack("=I", self._new("callback")))
        return self._synced.wait(timeout) and self._sock is not None

    def _read_loop(self) -> None:
        sock, buf, fds = self._sock, bytearray(), deque()
        assert sock is not None
        why = "closed"
        try:
            while True:
                data, anc, _flags, _addr = sock.recvmsg(65536, socket.CMSG_SPACE(28 * 4))
                for level, kind, raw in anc:
                    if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                        got = array.array("i")
                        got.frombytes(raw[:len(raw) - len(raw) % got.itemsize])
                        fds.extend(got)
                if not data:
                    break
                buf += data
                while len(buf) >= 8:
                    oid, word = struct.unpack_from("=II", buf)
                    size = word >> 16
                    if size < 8:
                        raise ClipboardError("unreadable message")
                    if len(buf) < size:
                        break
                    args = _Args(bytes(buf[8:size]))
                    del buf[:size]
                    self._event(oid, word & 0xFFFF, args, fds)
        except (OSError, ClipboardError, struct.error) as exc:
            why = str(exc)
        while fds:
            os.close(fds.popleft())
        if self._running and self._sock is sock:
            LOG.warning("The connection to the clipboard broke: %s", why)
            self.stop()
            if self.on_lost is not None:
                self.on_lost()

    def _event(self, oid: int, opcode: int, args: _Args, fds: deque) -> None:
        with self._lock:
            kind = self._kinds.get(oid, "")
            if oid == 1:
                if opcode == 0:
                    obj, code = args.uint(), args.uint()
                    raise ClipboardError(f"{self._kinds.get(obj, obj)}: {args.string()} ({code})")
                gone = args.uint()  # delete_id
                self._kinds.pop(gone, None)
                self._free.append(gone)
            elif kind == "registry":
                if opcode == 0:
                    number, name, version = args.uint(), args.string(), args.uint()
                    self._globals.setdefault(name, (number, version))
            elif kind == "callback":
                self._synced.set()
            elif kind == "device":
                self._device_event(opcode, args)
            elif kind == "source":
                self._source_event(oid, opcode, args, fds)
            elif kind == "offer" and opcode == 0:
                offer = self._offers.get(oid)
                if offer is not None and len(offer.mimes) < MAX_MIMES:
                    offer.mimes.append(args.string())

    def _device_event(self, opcode: int, args: _Args) -> None:
        if opcode == 2:  # finished: the seat is gone
            raise ClipboardError("the seat was removed")
        oid = args.uint()
        if opcode == 0:  # data_offer: a new object of the compositor's
            self._kinds[oid] = "offer"
            self._offers[oid] = _Offer()
        elif opcode == 1:  # selection
            old, self._serial = self._selection.id, self._serial + 1
            offer = self._offers.get(oid)
            self._selection = Selection(oid, tuple(offer.mimes) if offer else (), self._serial)
            self._drop_offer(old)
            with self._changed:
                self._news = self._selection
                self._changed.notify_all()
        elif opcode == 3:  # primary_selection: not for us, but it has to be let go
            old, self._primary = self._primary, oid
            self._drop_offer(old)

    def _drop_offer(self, oid: int) -> None:
        if oid and oid not in (self._selection.id, self._primary) and self._offers.pop(oid, None) is not None:
            self._kinds.pop(oid, None)
            self._send(oid, 1)

    def _source_event(self, oid: int, opcode: int, args: _Args, fds: deque) -> None:
        if opcode == 0:  # send: somebody pastes
            mime = args.string()
            if not fds:
                raise ClipboardError("a paste without its pipe")
            fd, source = fds.popleft(), self._sources.get(oid)
            if source is None or mime not in source.content:
                os.close(fd)
                return
            threading.Thread(target=_paste, args=(fd, source.content[mime], mime), name="clip-paste",
                             daemon=True).start()
        elif opcode == 1:  # cancelled: something else was copied
            source = self._sources.pop(oid, None)
            self._kinds.pop(oid, None)
            self._send(oid, 1)
            if source is not None and source.on_gone is not None:
                threading.Thread(target=source.on_gone, name="clip-gone", daemon=True).start()

    def _report_loop(self, sock: socket.socket) -> None:
        while True:
            with self._changed:
                while self._news is None and self._sock is sock:
                    self._changed.wait()
                if self._sock is not sock:
                    return
                news, self._news = self._news, None
            if self.on_change is None:
                continue
            try:
                self.on_change(news)
            except Exception:
                LOG.exception("handling a clipboard change failed")

    # -------------------------------------------------------------- use

    def selection(self) -> Selection:
        with self._lock:
            return self._selection

    def read(self, sel: Selection, mime: str, limit: int = MAX_READ, timeout: float = 10.0) -> Optional[bytes]:
        """The content in one of its types. None if the clipboard has changed, the program that owns it does
        not answer (timeout is the longest silence), or there are more than `limit` bytes."""
        r, w = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            try:
                with self._lock:
                    if sel.id not in self._offers or mime not in sel.mimes:
                        return None
                    os.set_blocking(w, True)  # the other program's end: many do not expect anything else
                    self._send(sel.id, 0, _string(mime), fd=w)
            except ClipboardError as exc:
                LOG.debug("reading the clipboard: %s", exc)
                return None
            finally:
                os.close(w)
            out = bytearray()
            poll = select.poll()
            poll.register(r, select.POLLIN)
            while True:
                if not poll.poll(timeout * 1000):
                    LOG.debug("the clipboard's owner does not send its %s", mime)
                    return None
                piece = os.read(r, 1 << 20)
                if not piece:
                    return bytes(out)
                out += piece
                if len(out) > limit:
                    return None
        finally:
            os.close(r)

    def read_text(self, sel: Selection, limit: int = MAX_READ) -> Optional[str]:
        mime = sel.pick(*TEXT_MIMES)
        raw = self.read(sel, mime, limit) if mime else None
        return None if raw is None else raw.decode("utf-8", "replace")

    def is_secret(self, sel: Selection) -> bool:
        """A password manager put it there."""
        return SECRET_MIME in sel.mimes and (self.read(sel, SECRET_MIME, 64, 2.0) or b"secret").strip() == b"secret"

    def offer(self, content: Mapping[str, Content], on_gone: Optional[Callable[[], None]] = None) -> str:
        """Put this on the clipboard: type -> bytes, or a function that gives them when it is pasted (it
        runs on a thread of its own; if it raises, nothing is pasted). on_gone() once something else is
        copied. Returns the token the selection will carry."""
        token = secrets.token_hex(8)
        with self._lock:
            if not self._ready:
                raise ClipboardError("not connected to the desktop")
            source = self._new("source")
            self._send(self._manager, 0, struct.pack("=I", source))
            self._sources[source] = _Source(dict(content), token, on_gone)
            for mime in (*content, f"{OWN_MIME};id={token}"):
                self._send(source, 0, _string(mime))
            self._send(self._device, 0, struct.pack("=I", source))
        return token

    def offer_text(self, text: str, on_gone: Optional[Callable[[], None]] = None) -> str:
        return self.offer(text_content(text), on_gone)


def text_content(text: str) -> dict[str, Content]:
    raw = text.encode("utf-8", "replace")
    return {m: raw for m in TEXT_MIMES}


def _paste(fd: int, content: Content, mime: str, stall: float = 30.0) -> None:
    """Write what is pasted into the other program's pipe."""
    try:
        data = content() if callable(content) else content
        os.set_blocking(fd, False)
        poll = select.poll()
        poll.register(fd, select.POLLOUT)
        view = memoryview(data)
        last = time.monotonic()
        while view:
            if not poll.poll(1000):
                if time.monotonic() - last > stall:
                    LOG.debug("pasting %s: the other program stopped reading", mime)
                    return
                continue
            view = view[os.write(fd, view[:1 << 20]):]
            last = time.monotonic()
    except BrokenPipeError:
        pass
    except Exception as exc:
        LOG.warning("Pasting %s failed: %s", mime, exc)
    finally:
        os.close(fd)
