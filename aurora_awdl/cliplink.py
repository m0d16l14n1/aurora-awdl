# SPDX-License-Identifier: GPL-2.0-only
"""Shared clipboard: the side of a device that calls the paired computers (the helper for macOS).

It keeps one question pending at each of them, tells them what is copied here, and sends them the files
that somebody pastes there. The other end, and what is said, is in clipshare. What this device's own
clipboard looks like is behind a Board, so the rest runs, and is tested, on any system.

Standard library only, and nothing newer than Python 3.9: it runs with the Python that Apple ships.
"""

from __future__ import annotations

import base64
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import errno
import hashlib
import json
import logging
import os
from pathlib import Path
import socket
import struct
import sys
import threading
import time
from typing import Callable, Deque, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from .clipcopy import (
    CHUNK,
    MAX_IMAGE,
    MAX_LIST,
    SHARED,
    TEXT,
    ClipError,
    Copy,
    Shelf,
    list_inside,
    now,
    open_inside,
    pieces,
    split_path,
)
from .clippair import CLIP_PORT, CLIP_SERVICE, Address, Devices, Identity, call, client_context, request
from .mdns import MDNS_IPV6_GROUP, MDNS_PORT, build_ptr_query, extract_service_records, parse_mdns_packet

LOG = logging.getLogger(__name__)

ANSWER = 65.0  # the longest a question stays open, and somewhat more
RETRY = (0.0, 1.0, 2.0, 5.0, 10.0, 15.0)
POLL = 0.4
MAX_FILES = 200 << 20  # files up to this size in all are fetched as soon as they are copied
MAX_COUNT = 5000
KEEP = 4
ECHO = 2.0  # some programs put what was copied there once more, at once. Later the user has done it.


class Board:
    """The clipboard of the computer this runs on."""

    def news(self) -> Optional[Copy]:
        """What was copied since the last call, or None. An empty Copy for what the others must not have.
        What put() has put there is no news."""
        raise NotImplementedError

    def put(self, data: Dict[str, bytes], files: List[Path]) -> None:
        raise NotImplementedError


class Found:
    """A computer on the local network that shares its clipboard."""

    def __init__(self, ident: str, name: str, pairing: bool, addrs: List[Address]) -> None:
        self.ident, self.name, self.pairing, self.addrs = ident, name, pairing, addrs


def discover(ident: str = "", seconds: float = 2.0) -> List[Found]:
    """Ask the local network. With ident (the start of a fingerprint), only until that one has answered."""
    skip = ("lo", "utun", "gif", "stf", "awdl", "llw", "anpi", "docker", "veth", "br-")
    query = build_ptr_query(CLIP_SERVICE, unicast_response=True)
    found: Dict[str, Found] = {}
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)

        def ask() -> None:
            for index, name in socket.if_nameindex():
                if name.startswith(skip):
                    continue
                try:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, struct.pack("@I", index))
                    s.sendto(query, (MDNS_IPV6_GROUP, MDNS_PORT, 0, index))
                except OSError:  # it is down, or has no IPv6
                    continue

        ask()
        end, again = time.monotonic() + seconds, time.monotonic() + seconds / 3
        while time.monotonic() < end and not (ident and ident in found):
            if time.monotonic() > again:
                ask()
                again = end
            s.settimeout(max(0.01, min(end, again) - time.monotonic()))
            try:
                data, src = s.recvfrom(9000)
            except socket.timeout:
                continue
            except OSError:
                break
            parsed = parse_mdns_packet(data)
            for r in extract_service_records(parsed, service_type=CLIP_SERVICE) if parsed else []:
                who = r.instance.lower()
                addrs: List[Address] = [(r.ipv4, r.port)] if r.ipv4 else []
                if str(src[0]).startswith("fe80"):
                    try:
                        addrs.append((str(src[0]).split("%")[0], r.port, socket.if_indextoname(src[3])))
                    except OSError:
                        pass
                if addrs:
                    found[who] = Found(who, r.txt.get("name", ""), r.txt.get("pair") == "1", addrs)
    return list(found.values())


class Link:
    """One paired computer."""

    def __init__(self, hub: "ClipHub", dev: dict) -> None:
        self.hub, self.id, self.name = hub, dev["id"], dev["name"]
        self.online = False
        self.why = ""
        self.met = bool(dev.get("met"))  # there was a connection some time
        self.blocked = False  # the system does not let us use the local network, it seems
        self._ctx = client_context(hub.me, dev["cert"])
        self._addr: Optional[Address] = tuple(dev["addr"]) if dev.get("addr") else None
        self._after = -1
        self._out: Optional[Copy] = None  # what is still to be told
        self._sending = threading.Lock()
        self._sock: Optional[socket.socket] = None
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._over = False
        self._seen: Deque[str] = deque(maxlen=512)
        self._slots = threading.BoundedSemaphore(20)
        self._copy_no = 0
        threading.Thread(target=self._run, name="clip-link", daemon=True).start()

    def stop(self) -> None:
        self._over = True
        self.kick()

    def kick(self) -> None:
        """The connection may be dead, or it is time to try once more."""
        self._wake.set()
        with self._lock:
            sock, self._sock = self._sock, None
        if sock is not None:
            try:
                socket.socket.shutdown(sock, socket.SHUT_RDWR)
            except OSError:
                pass

    # --------------------------------------------------------- the question

    def _run(self) -> None:
        fails = 0
        while not self._over:
            self._wake.clear()
            try:
                msg = call(self._addrs(fails > 1), self._ctx, "GET", "/wait?after=%d" % self._after, timeout=ANSWER,
                           on_open=self._opened)
                fails = 0
                if msg.get("bye"):
                    self.hub.removed(self)
                    return
                self._state(True)
                if not self.met:
                    self.met, self.blocked = True, False
                    self.hub.known.update(self.id, met=True)
                self._got(msg)
                continue
            except ClipError as exc:
                # It has removed us, or cannot be talked to: no use in asking often
                self._state(False, "it no longer knows this device" if exc.status == 401 else str(exc))
                pause = 60.0
            except OSError as exc:
                LOG.debug("%s: %s", self.name, exc)
                pause = RETRY[min(fails, len(RETRY) - 1)]
                fails += 1
                # macOS answers this to a program that it does not let use the local network. A computer that
                # is off can look the same, but not one that has never been reached since it was paired
                self.blocked = sys.platform == "darwin" and exc.errno == errno.EHOSTUNREACH and not self.met and \
                    fails > 3
                if fails > 1:
                    self._state(False, "macOS does not let it use the local network" if self.blocked else "")
            except Exception:
                LOG.exception("%s", self.name)
                pause = 15.0
            self._wake.wait(pause)
        self.online = False

    def _addrs(self, look: bool) -> List[Address]:
        old = [self._addr] if self._addr else []
        if old and not look:
            return old
        ident = self.id[:16]
        return [a for f in self.hub.find(ident) if f.ident == ident for a in f.addrs] + old

    def _opened(self, addr: Address, sock) -> None:
        with self._lock:
            self._sock = sock
        if self._over:
            self.kick()  # stop() came while there was no connection yet that it could have ended
            return
        if addr != self._addr:
            self._addr = addr
            self.hub.known.update(self.id, addr=list(addr))
        if self._out is not None:
            self._start(self._send)

    def _state(self, online: bool, why: str = "") -> None:
        if (online, why) != (self.online, self.why):
            self.online, self.why = online, why
            LOG.info("%s: %s", self.name, "connected" if online else why or "not reachable")
            self.hub.changed()

    def _start(self, func: Callable, *args) -> None:
        threading.Thread(target=func, args=args, name="clip-work", daemon=True).start()

    def _got(self, msg: dict) -> None:
        for ask in msg.get("wants") or []:
            ticket = str(ask.get("ticket") or "")
            with self._lock:
                new = bool(ticket) and ticket not in self._seen
                if new:
                    self._seen.append(ticket)
            if new:
                self._start(self._serve, ticket, ask)
        clip = msg.get("clip")
        if clip:
            self._copy_no += 1
            self._start(self._apply, self._copy_no, clip, now() - max(0.0, float(clip.get("age") or 0.0)))
        self._after = int(msg.get("seq", -1))

    # ----------------------------------------------------------- copied here

    def tell(self, copy: Optional[Copy]) -> None:
        """This was copied. None: what is still to be told is out of date."""
        self._out = copy
        if copy is not None:
            if self.online:
                self._start(self._send)
            else:
                self.kick()

    def _send(self) -> None:
        with self._sending:
            copy = self._out
            if copy is None:
                return
            try:
                call(self._addrs(False), self._ctx, "POST", "/clip", copy.describe())
            except ClipError as exc:
                LOG.info("%s did not take what was copied: %s", self.name, exc)
            except FileNotFoundError:
                LOG.debug("the copied files are gone")
            except OSError as exc:
                LOG.debug("%s: %s", self.name, exc)  # told once it is there again
                return
            if self._out is copy:
                self._out = None

    def _serve(self, ticket: str, ask: dict) -> None:
        """Somebody pastes over there what was copied here."""
        fh, headers, begun = None, {}, []

        def noted(parts):
            for part in parts:
                begun.append(True)
                yield part
        with self._slots:
            try:
                copy, kind = self.hub.copy_of(str(ask.get("id"))), ask.get("kind")
                if kind == "file":
                    fh = os.fdopen(open_inside(copy.files[int(ask["n"])], str(ask.get("path") or "")), "rb")
                    offset = int(ask.get("offset") or 0)
                    size = max(0, os.fstat(fh.fileno()).st_size - offset)
                    fh.seek(offset)
                    body = pieces(fh, size)
                else:
                    raw = copy.read(str(ask.get("type"))) if kind == "type" else \
                        json.dumps({"files": list_inside(copy.files[int(ask["n"])])}).encode("utf-8")
                    size, body = len(raw), iter([raw])
            except (OSError, LookupError, ValueError, ClipError) as exc:
                LOG.debug("%s asks for %s: %s", self.name, ask, exc)
                size, body, headers = 0, iter(()), {"X-Gone": "it is no longer there"}
            try:
                with request(self._addrs(False), self._ctx, "PUT", "/want/" + ticket, noted(body),
                             {"Content-Length": str(size), **headers}, timeout=600.0) as r:
                    r.read()
            except OSError as exc:
                LOG.debug("%s: sending a file: %s", self.name, exc)  # the paste was cancelled, mostly
                with self._lock:
                    if not begun and ticket in self._seen:
                        self._seen.remove(ticket)  # it could not be reached: if it asks once more it gets it
            finally:
                if fh is not None:
                    fh.close()

    # ---------------------------------------------------------- copied there

    def _apply(self, no: int, clip: dict, at: float) -> None:
        def current() -> bool:
            return no == self._copy_no and at > self.hub.newest and not self._over

        for pause in (1.0, 4.0, 0.0):
            if not current():
                return
            try:
                data, files = self._fetch(clip, current)
            except ClipError as exc:
                self.hub.notice("Copied on %s: %s" % (self.name, exc))
                return
            except (OSError, ValueError) as exc:
                LOG.info("%s: what was copied did not come: %s", self.name, exc)
                time.sleep(pause)
                continue
            if data or files:
                self.hub.put(at, data, files)
            return

    def _get(self, clip: dict, what: str, **args):
        return request(self._addrs(False), self._ctx, "GET",
                       "/clip/%s/%s?%s" % (clip["id"], what, urlencode(args, errors="surrogatepass")), timeout=30.0)

    def _load(self, clip: dict, limit: int, what: str, **args) -> bytes:
        with self._get(clip, what, **args) as r:
            size = int(r.headers.get("Content-Length") or 0)
            if r.status != 200 or size > limit:
                raise OSError("it answered %d" % r.status)
            raw = r.read()
            if len(raw) != size:
                raise OSError("the connection broke")
            return raw

    def _fetch(self, clip: dict, current: Callable[[], bool]) -> Tuple[Dict[str, bytes], List[Path]]:
        """Everything about a copy: programs here cannot be made to wait for it when they paste."""
        if clip.get("files"):
            return {}, self._fetch_files(clip, current)
        data = {m: base64.b64decode(r) for m, r in (clip.get("data") or {}).items() if m in SHARED}
        for mime in clip.get("types") or {}:
            if mime in SHARED and mime not in data and current():
                try:
                    data[mime] = self._load(clip, MAX_IMAGE, "type", type=mime)
                except OSError:
                    if not data:
                        raise
        return data, []

    def _fetch_files(self, clip: dict, current: Callable[[], bool]) -> List[Path]:
        jobs: List[Tuple[int, str, str, int, float]] = []  # n, path inside, path here, size, mtime
        folders: List[Tuple[str, float]] = []
        tops: List[str] = []
        total = 0
        for n, f in enumerate(clip["files"]):
            name = _writable(str(f.get("name") or ""))
            if split_path(name) is None or "/" in name or name in tops:
                continue
            tops.append(name)
            inner = [dict(f, path="")]
            if f.get("dir"):
                folders.append((name, float(f.get("mtime") or 0)))
                inner = json.loads(self._load(clip, 64 << 20, "list", n=n).decode("utf-8")).get("files") or []
            for g in inner[:MAX_LIST]:
                path = str(g.get("path") or "")
                if path and split_path(path) is None:
                    continue
                here = name + ("/" + _writable(path) if path else "")
                if path and g.get("dir"):
                    folders.append((here, float(g.get("mtime") or 0)))
                    continue
                jobs.append((n, path, here, int(g.get("size") or 0), float(g.get("mtime") or 0)))
                total += jobs[-1][3]
        if total > MAX_FILES or len(jobs) > MAX_COUNT:
            raise ClipError("that is too much for the clipboard (over %s). Send it with AirDrop."
                            % ("%d MB" % (MAX_FILES >> 20) if total > MAX_FILES else "%d files" % MAX_COUNT))
        if not self.hub.shelf.room(total):
            raise ClipError("there is no room for the files on this device")
        box = self.hub.shelf.new()
        for here, _mtime in folders:
            (box / here).mkdir(parents=True, exist_ok=True)

        def fetch(job: Tuple[int, str, str, int, float]) -> None:
            n, path, here, _size, mtime = job
            if not current():
                raise OSError("something else was copied")
            with self._get(clip, "file", n=n, path=path) as r, open(str(box / here), "xb") as out:
                left = int(r.headers.get("Content-Length") or 0)
                if r.status != 200:
                    raise OSError("it answered %d" % r.status)
                while left > 0 and current():
                    piece = r.read(min(CHUNK, left))
                    if not piece:
                        raise OSError("the connection broke")
                    out.write(piece)
                    left -= len(piece)
            os.utime(str(box / here), (mtime, mtime))

        with ThreadPoolExecutor(6) as pool:
            for _ in pool.map(fetch, jobs):
                pass
        for here, mtime in reversed(folders):
            os.utime(str(box / here), (mtime, mtime))
        return [box / t for t in tops]


def _writable(name: str) -> str:
    """Linux takes names that are not text; other systems do not."""
    return name.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


class ClipHub:
    """This device's clipboard and its links to the paired computers. run() does not return before stop()."""

    def __init__(self, folder: Path, board: Board, cache: Path, on_notice: Optional[Callable[[str], None]] = None,
                 on_state: Optional[Callable[[], None]] = None,
                 find: Callable[[str], List[Found]] = discover) -> None:
        self.me = Identity(folder)
        self.known = Devices(Path(folder) / "devices.json")
        self.board, self.find = board, find
        self.shelf = Shelf(cache)
        self.on_notice, self.on_state = on_notice, on_state
        self.newest = float("-inf")  # when what is on the clipboard was copied, here or there
        self.links: Dict[str, Link] = {}
        self._copies: Deque[Copy] = deque(maxlen=KEEP)
        self._last, self._last_at = b"", float("-inf")  # the last text, from here or there, and when
        self._lock = threading.RLock()
        self._stop = threading.Event()

    def run(self) -> None:
        self.shelf.clear()
        with self._lock:
            self.board.news()  # what was copied before we started stays here
        slept, look = now() - time.monotonic(), 0.0
        while not self._stop.is_set():
            try:
                self._poll()
                if time.monotonic() >= look:
                    look = time.monotonic() + 2.0
                    self._pair_up()
                if now() - time.monotonic() - slept > 3.0:
                    slept = now() - time.monotonic()
                    LOG.debug("the computer was asleep")
                    for link in list(self.links.values()):
                        link.kick()
            except Exception:
                LOG.exception("the shared clipboard")
            self._stop.wait(POLL)
        for link in self.links.values():
            link.stop()

    def stop(self) -> None:
        self._stop.set()

    def removed(self, link: Link) -> None:
        """The other computer has removed us."""
        self.known.remove(link.id)
        self.notice("%s no longer shares its clipboard with this device" % link.name)

    def _pair_up(self) -> None:
        """Pairing and removing are done by another program."""
        devs = {d["id"]: d for d in self.known.all()}
        for fp in [fp for fp in self.links if fp not in devs]:
            self.links.pop(fp).stop()
            self.changed()
        for fp, dev in devs.items():
            if fp not in self.links:
                self.links[fp] = Link(self, dev)
                self.changed()

    def _poll(self) -> None:
        with self._lock:
            copy = self.board.news()
            if copy is None:
                return
            self.newest = copy.at
            text = copy.data.get(TEXT)
            digest = hashlib.sha256(text).digest() if text else b""
            again, self._last_at = copy.at - self._last_at < ECHO, copy.at
            if digest and digest == self._last and again:
                return  # some other program put it there once more
            self._last = digest
            if copy:
                self._copies.append(copy)
        for link in list(self.links.values()):
            link.tell(copy or None)

    def put(self, at: float, data: Dict[str, bytes], files: List[Path]) -> None:
        """From a link: what was copied there at that time."""
        with self._lock:
            self._poll()  # in the last moment something may have been copied here
            if at <= self.newest:
                return
            self.newest = at
            self._last = hashlib.sha256(data[TEXT]).digest() if TEXT in data else b""
            self._last_at = now()
            self.board.put(data, files)
        for link in list(self.links.values()):
            link.tell(None)
        self.shelf.prune()

    def copy_of(self, copy_id: str) -> Copy:
        with self._lock:
            for copy in self._copies:
                if copy.id == copy_id:
                    return copy
        raise LookupError("no such copy")

    def notice(self, text: str) -> None:
        LOG.info("%s", text)
        if self.on_notice is not None:
            self.on_notice(text)

    def changed(self) -> None:
        if self.on_state is not None:
            self.on_state()


__all__ = ["CLIP_PORT", "Board", "ClipHub", "Found", "Link", "discover"]
