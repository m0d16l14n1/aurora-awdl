# SPDX-License-Identifier: GPL-2.0-only
"""The clipboard shared both ways with devices that were paired: this side of it.

A paired device (a Mac with the helper in mac/) always calls here, so it needs no open port. It keeps
one question pending, "what is new?" (/wait), and gets the answer when something is copied here, or
when somebody here pastes a file that is still over there; it then sends that file (/want). What was
copied over there it tells with /clip. Who may call, and the pairing: clippair.

A copy is told of, not sent: short text comes along, pictures follow at once, files when they are pasted.
Both sides say how long ago a copy was made instead of when, so no clocks have to agree.
"""

from __future__ import annotations

import base64
from collections import OrderedDict, deque
import errno
import fcntl
import hashlib
from http.server import BaseHTTPRequestHandler
import json
import logging
import os
from pathlib import Path
import secrets
import select
import socket
import ssl
import struct
import threading
import time
from typing import Callable, Iterator, Optional
from urllib.parse import parse_qs, urlsplit

from . import clipfs
from .clipcopy import (
    CHUNK,
    HTML,
    MAX_IMAGE,
    MAX_LIST,
    PNG,
    RTF,
    SHARED,
    TEXT,
    ClipError,
    Copy,
    Once,
    list_inside,
    now,
    open_inside,
    pieces,
    split_path,
)
from .clipdata import URI_LIST, files_content, image_content, paths_of
from .clippair import CLIP_PORT, CLIP_SERVICE, MAX_JSON, Devices, Identity, PairHost, clean_name, server_context
from .http_proto import LocalHTTPServer
from .mdns import LinkLocalMdns
from .sockopts import tune_tcp
from .wlclip import SECRET_MIME, TEXT_MIMES, ClipboardError, Content, Selection, text_content

LOG = logging.getLogger(__name__)

WAIT = 50.0  # seconds a question stays pending
GRACE = 8.0  # between two questions a device is still there
CHECK = 4.0  # is the one that asked still there?
FAREWELL = 3.0  # for a device to ask once more, and hear that it was removed
AGAIN = 3.0  # until a device is asked once more for a file that has not come
PATIENCE = 20.0  # for the first or the next piece of a file
MAX_TEXT = 64 << 20
FETCH_NOW = 16 << 20  # a picture up to this size is fetched before anybody pastes it
KEEP = 4  # copies whose files can still be fetched
KDE_CUT = "application/x-kde-cutselection"


# ------------------------------------------------------- what we ask them for


class _Want:
    """Something that is pasted here and has to come from there. The device sends it in a request of its
    own; read() is the other end of that."""

    LIMIT = 4 << 20  # bytes that wait to be read

    def __init__(self, **ask) -> None:
        self.ticket = secrets.token_hex(12)
        self.ask = {"ticket": self.ticket, **ask}  # id, kind: type | file | list; type; n, path, offset
        self.told_at = float("-inf")
        self._cond = threading.Condition()
        self._pieces: deque[bytes] = deque()
        self._held = 0
        self._over = ""  # why nothing more comes; "end" when it is complete
        self._closed = False

    @property
    def failed(self) -> bool:
        return self._over not in ("", "end")

    def read(self, n: int = -1) -> bytes:
        with self._cond:
            if not self._cond.wait_for(lambda: self._pieces or self._over, PATIENCE):
                self._over = "it does not answer"
                raise TimeoutError(errno.ETIMEDOUT, self._over)
            if not self._pieces:
                if self._over == "end":
                    return b""
                raise OSError(errno.EIO, self._over)
            piece = self._pieces.popleft()
            if 0 <= n < len(piece):
                self._pieces.appendleft(piece[n:])
                piece = piece[:n]
            self._held -= len(piece)
            self._cond.notify_all()
            return piece

    def read_all(self, limit: int) -> bytes:
        out = bytearray()
        while piece := self.read():
            out += piece
            if len(out) > limit:
                raise OSError(errno.EFBIG, "too large")
        return bytes(out)

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._pieces.clear()
            self._cond.notify_all()

    # the other end

    def feed(self, piece: bytes) -> bool:
        """False if nobody reads it any more."""
        with self._cond:
            self._cond.wait_for(lambda: self._held < self.LIMIT or self._closed, 600.0)
            if self._closed or self._held >= self.LIMIT:
                return False
            self._pieces.append(piece)
            self._held += len(piece)
            self._cond.notify_all()
            return True

    def finish(self, why: str = "end") -> None:
        with self._cond:
            self._over = self._over or why
            self._cond.notify_all()


class _Peer:
    """A paired device, as far as it is here now."""

    def __init__(self) -> None:
        self.turn = 0  # of its questions only the last one counts
        self.waiting = 0
        self.last = float("-inf")
        self.wants: dict[str, _Want] = {}

    @property
    def online(self) -> bool:
        return self.waiting > 0 or time.monotonic() - self.last < GRACE


# ------------------------------------------------------------------ server


class _Server(LocalHTTPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 16
    MAX, MAX_EACH = 64, 24

    def __init__(self, share: "ClipShare", port: int) -> None:
        self.share = share
        self._lock = threading.Lock()
        self._open: dict[socket.socket, str] = {}
        self._tls: dict[socket.socket, ssl.SSLSocket] = {}
        super().__init__(("::", port), _Handler)

    def server_bind(self) -> None:
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        tune_tcp(self.socket)
        super().server_bind()

    def process_request(self, request, client_address) -> None:
        with self._lock:
            each = sum(1 for a in self._open.values() if a == client_address[0])
            full = len(self._open) >= self.MAX or each >= self.MAX_EACH
            if not full:
                self._open[request] = client_address[0]
        if full:
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def finish_request(self, request, client_address) -> None:
        # The handshake is here, on the connection's own thread: a slow one holds nobody else
        request.settimeout(10.0)
        with self.share.context().wrap_socket(request, server_side=True) as tls:
            tls.settimeout(PATIENCE * 2)
            with self._lock:
                self._tls[request] = tls
            self.RequestHandlerClass(tls, client_address, self)

    def shutdown_request(self, request) -> None:
        with self._lock:
            self._open.pop(request, None)
            self._tls.pop(request, None)
        try:
            super().shutdown_request(request)
        except OSError:
            pass

    def handle_error(self, request, client_address) -> None:
        LOG.debug("clipboard: %s", client_address[0], exc_info=True)

    def end(self) -> None:
        """No more calls. Those that are being answered, like a pending question, get a moment to finish."""
        self.shutdown()
        self.server_close()
        end = time.monotonic() + 1.0
        while self._open and time.monotonic() < end:
            time.sleep(0.02)
        self.hang_up()

    def hang_up(self) -> None:
        with self._lock:
            conns = [self._tls.get(c, c) for c in self._open]
        for c in conns:
            try:
                socket.socket.shutdown(c, socket.SHUT_RDWR)  # not TLS's own, which is not for another thread
            except OSError:
                pass


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "aurora-clip", ""
    server: _Server

    def log_message(self, fmt, *args) -> None:
        LOG.debug("clipboard %s: " + fmt, self.client_address[0], *args)

    def do_GET(self) -> None:
        self._serve("GET")

    def do_POST(self) -> None:
        self._serve("POST")

    def do_PUT(self) -> None:
        self._serve("PUT")

    def _serve(self, method: str) -> None:
        self.close_connection = True
        share, url = self.server.share, urlsplit(self.path)
        parts, args = url.path.strip("/").split("/"), {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            if method == "POST" and parts[0] == "pair" and len(parts) == 2:
                self._json(share.pairing.handle(parts[1], self._message(65536), self.client_address[0]))
                return
            der = self.connection.getpeercert(binary_form=True)
            fp = hashlib.sha256(der).hexdigest() if der else ""
            dev = share.known.get(fp) if fp else None
            if dev is None and method == "GET" and parts == ["wait"] and share.is_leaving(fp):
                self._json({"bye": True})
                share.told(fp)
            elif dev is None:
                self._say(401, "not paired")
            elif method == "GET" and parts == ["wait"]:
                answer = share.wait(dev, int(args.get("after", -1)), self._gone)
                self._json(answer)
                if answer.get("bye"):
                    share.told(fp)
            elif method == "POST" and parts == ["bye"]:
                self._json({})
                share.remove(fp, tell=False)  # this may end the server, and this connection
            elif method == "POST" and parts == ["clip"]:
                share.take(dev, self._message(MAX_JSON))
                self._json({})
            elif method == "PUT" and parts[0] == "want" and len(parts) == 2:
                self._put(share, dev, parts[1])
            elif method == "GET" and parts[0] == "clip" and len(parts) == 3:
                self._get(share, parts[1], parts[2], args)
            else:
                self._say(404, "no such thing")
        except ClipError as exc:
            self._say(403, str(exc))
        except (FileNotFoundError, PermissionError, LookupError):
            self._say(404, "that is no longer there")
        except ValueError as exc:
            self._say(400, str(exc))

    def _gone(self) -> bool:
        """It sends nothing while it waits for the answer: whatever comes is the end of the connection."""
        poll = select.poll()
        poll.register(self.connection, select.POLLIN)
        return bool(poll.poll(0))

    def _message(self, limit: int) -> dict:
        size = int(self.headers.get("Content-Length") or 0)
        if not 0 <= size <= limit:
            raise ValueError("too large")
        out = json.loads(self.rfile.read(size) or b"{}")
        if not isinstance(out, dict):
            raise ValueError("not a message")
        return out

    def _head(self, status: int, size: int, kind: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(size))
        self.send_header("Connection", "close")
        self.end_headers()

    def _say(self, status: int, text: str) -> None:
        raw = text.encode()
        self._head(status, len(raw), "text/plain; charset=utf-8")
        self.wfile.write(raw)

    def _json(self, msg: dict) -> None:
        raw = json.dumps(msg).encode()
        self._head(200, len(raw), "application/json")
        self.wfile.write(raw)

    def _get(self, share: "ClipShare", copy_id: str, what: str, args: dict[str, str]) -> None:
        copy = share.copy_of(copy_id)
        if what == "type":
            raw = copy.read(args.get("type", ""))
            self._head(200, len(raw), "application/octet-stream")
            self.wfile.write(raw)
            return
        n = int(args.get("n", 0))
        if what not in ("list", "file") or not 0 <= n < len(copy.files):
            raise LookupError
        if what == "list":
            self._json({"files": list_inside(copy.files[n])})
            return
        with os.fdopen(open_inside(copy.files[n], args.get("path", "")), "rb") as fh:
            size, offset = os.fstat(fh.fileno()).st_size, int(args.get("offset", 0))
            if not 0 <= offset <= size:
                raise ValueError("beyond the end")
            fh.seek(offset)
            self._head(200, size - offset, "application/octet-stream")
            for piece in pieces(fh, size - offset):
                self.wfile.write(piece)

    def _put(self, share: "ClipShare", dev: dict, ticket: str) -> None:
        want, left = share.take_want(dev, ticket), int(self.headers.get("Content-Length") or 0)
        if self.headers.get("X-Gone"):
            want.finish(clean_name(self.headers["X-Gone"], "it is no longer there"))
            self._json({})
            return
        try:
            while left > 0:
                piece = self.rfile.read1(min(CHUNK, left))
                if not piece:
                    raise OSError("it ended early")
                left -= len(piece)
                if not want.feed(piece):
                    return  # the paste was cancelled; closing the connection tells them
            want.finish()
        except OSError as exc:
            want.finish(str(exc) or "the connection broke")
            raise
        self._json({})


# --------------------------------------------------------------- being found


def lan() -> Optional[tuple[str, str, str]]:
    """The interface of the default route with its IPv4 address and its IPv6 link-local one ("" if none)."""
    try:
        routes = [line.split() for line in Path("/proc/net/route").read_text().splitlines()[1:]]
        name = min((r for r in routes if r[1] == "00000000" and r[7] == "00000000"), key=lambda r: int(r[6]))[0]
    except (OSError, ValueError, IndexError):
        return None
    v4 = v6 = ""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            got = fcntl.ioctl(s, 0x8915, struct.pack("256s", name.encode()[:15]))  # SIOCGIFADDR
            v4 = socket.inet_ntoa(got[20:24])
        except OSError:
            pass
    try:
        for line in Path("/proc/net/if_inet6").read_text().splitlines():
            raw, _index, _plen, scope, _flags, dev = line.split()
            if dev == name and scope == "20":
                v6 = socket.inet_ntop(socket.AF_INET6, bytes.fromhex(raw))
    except (OSError, ValueError):
        pass
    return name, v4, v6


class _Beacon:
    """Says on the local network where we are, for as long as there is somebody to look for it."""

    def __init__(self, share: "ClipShare", where: Callable[[], Optional[tuple[str, str, str]]] = lan) -> None:
        self.share, self.where = share, where
        self._stop = threading.Event()
        self.again = threading.Event()
        self._thread = threading.Thread(target=self._run, name="clip-beacon", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.again.set()
        self._thread.join(3)

    def _run(self) -> None:
        mdns: Optional[LinkLocalMdns] = None
        now: object = None
        while not self._stop.is_set():
            self.again.clear()
            self.share.look_around()
            place, txt = self.where(), self.share.txt()
            if (place, txt) != now:
                if mdns is not None:
                    mdns.stop()
                    mdns = None
                now = (place, txt)
                if place is not None and place[2]:
                    ident = self.share.me.fp[:16]
                    try:
                        mdns = LinkLocalMdns(place[0], host_label=f"aurora-{ident[:8]}", ipv6=place[2])
                        mdns.start()
                        mdns.register_service(CLIP_SERVICE, ident, self.share.port, txt=txt, ipv4=place[1] or None)
                    except OSError as exc:
                        LOG.debug("cannot be found on %s: %s", place[0], exc)
                        mdns, now = None, None
            self.again.wait(5.0)
        if mdns is not None:
            mdns.stop()


# ------------------------------------------------------------------ the rest


class ClipShare:
    """on_copy(device, what), on_notice(text), on_state() as in ClipboardService. on_pair(name, kind, code):
    show the digits and call answer(); on_pair_end(device or None, why). All from other threads."""

    def __init__(self, folder: Path, clip, mount: Path, name: Callable[[], str] = socket.gethostname,
                 port: int = CLIP_PORT, where=lan) -> None:
        self.folder, self.clip, self.mount, self.name = Path(folder), clip, Path(mount), name
        self._want_port, self.port, self._where = port, port, where
        self.on_copy: Optional[Callable[[str, str], None]] = None
        self.on_notice: Optional[Callable[[str], None]] = None
        self.on_state: Optional[Callable[[], None]] = None
        self.on_pair: Optional[Callable[[str, str, str], None]] = None
        self.on_pair_end: Optional[Callable[[Optional[dict], str], None]] = None
        self.known = Devices(self.folder / "devices.json")
        self.error = ""
        self._me: Optional[Identity] = None
        self._pairing: Optional[PairHost] = None
        self._cond = threading.Condition(threading.RLock())
        self._control = threading.Lock()  # one start or stop at a time
        self._peers: dict[str, _Peer] = {}
        self._online: tuple[str, ...] = ()
        self._copies: deque[Copy] = deque(maxlen=KEEP)
        self._seq = int(time.time() * 1000)  # goes on after a restart
        self._news: Optional[Copy] = None
        self._newest = float("-inf")  # when what is on the clipboard was copied, here or there
        self._last = b""  # the digest of the last text that went either way
        self._on = False
        self._server: Optional[_Server] = None
        self._beacon: Optional[_Beacon] = None
        self._fs: Optional[clipfs.ClipFs] = None
        self._ctx: Optional[ssl.SSLContext] = None
        self._ctx_for: list[str] = []
        self._closer: Optional[threading.Timer] = None
        self._leaving: dict[str, str] = {}  # removed, but not told yet: fingerprint and certificate
        self._apply = threading.Lock()

    # ------------------------------------------------------------- control

    @property
    def me(self) -> Identity:
        if self._me is None:
            self._me = Identity(self.folder)
        return self._me

    @property
    def pairing(self) -> PairHost:
        if self._pairing is None:
            self._pairing = PairHost(self.me, self.name, self.known, self._pair_asked, self._paired,
                                     lambda why: self._pair_ended(None, why))
        return self._pairing

    def start(self) -> None:
        self._on = True
        self._sync()

    def stop(self) -> None:
        self._on = False
        if self._pairing is not None:
            self._pairing.set_open(0)
        self._sync()

    def _sync(self) -> None:
        """Listen while there is somebody who may call, and only then."""
        with self._control:
            wanted = self._on and (bool(self.known.all()) or (self._pairing is not None and self._pairing.open))
            if wanted and self._server is None:
                try:
                    self._server = self._listen()
                except OSError as exc:
                    self.error = f"Paired devices cannot call: {exc.strerror}"
                    LOG.warning("Shared clipboard: %s", self.error)
                else:
                    self.error, self.port = "", self._server.server_address[1]
                    threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.5},
                                     name="clip-server", daemon=True).start()
                    self._beacon = _Beacon(self, self._where)
            elif not wanted and self._server is not None:
                server, self._server = self._server, None
                beacon, self._beacon = self._beacon, None
                with self._cond:
                    for peer in self._peers.values():
                        peer.turn += 1
                        for want in peer.wants.values():
                            want.finish("the shared clipboard was turned off")
                    self._peers.clear()
                    self._cond.notify_all()
                if beacon is not None:
                    beacon.stop()
                server.end()
                if self._fs is not None:
                    self._fs.stop()
                    self._fs = None
            elif self._beacon is not None:
                self._beacon.again.set()
        self._tell()

    def _listen(self) -> _Server:
        try:
            return _Server(self, self._want_port)
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE:
                raise
            # Devices look for us, they do not depend on the port
            LOG.info("Port %d is in use, taking another", self._want_port)
            return _Server(self, 0)

    @property
    def running(self) -> bool:
        return self._server is not None

    def context(self) -> ssl.SSLContext:
        certs = [d["cert"] for d in self.known.all()]
        with self._cond:
            certs += self._leaving.values()
            if self._ctx is None or certs != self._ctx_for:
                self._ctx, self._ctx_for = server_context(self.me, certs), certs
            return self._ctx

    def txt(self) -> dict[str, str]:
        """What the network is told: a name only while a device is to be paired."""
        if self._pairing is not None and self._pairing.open:
            return {"v": "1", "pair": "1", "name": clean_name(self.name())}
        return {"v": "1"}

    def _tell(self) -> None:
        if self.on_state is not None:
            self.on_state()

    # ------------------------------------------------------------- devices

    def open_pairing(self, seconds: float = 600.0) -> None:
        self.pairing.set_open(seconds)
        if self._closer is not None:
            self._closer.cancel()
        self._closer = threading.Timer(seconds + 1, self._sync)
        self._closer.daemon = True
        self._closer.start()
        self._sync()

    def close_pairing(self) -> None:
        if self._closer is not None:
            self._closer.cancel()
        self.pairing.set_open(0)
        self._sync()

    def answer(self, same: bool) -> bool:
        return self.pairing.answer(same)

    def _pair_asked(self, name: str, kind: str, code: str) -> None:
        if self.on_pair is not None:
            self.on_pair(name, kind, code)

    def _paired(self, dev: dict) -> None:
        LOG.info("Paired with %s", dev["name"])
        self.pairing.set_open(0)
        self._pair_ended(dev, "")
        threading.Thread(target=self._sync, name="clip-sync", daemon=True).start()

    def _pair_ended(self, dev: Optional[dict], why: str) -> None:
        if self.on_pair_end is not None:
            self.on_pair_end(dev, why)

    def remove(self, fp: str, tell: bool = True) -> None:
        with self._cond:
            dev, peer = self.known.get(fp), self._peers.pop(fp, None)
            if dev is not None and tell and peer is not None and peer.online:
                self._leaving[fp] = dev["cert"]
            self.known.remove(fp)
            if peer is not None:
                peer.turn += 1
                for want in peer.wants.values():
                    want.finish("that device was removed")
            self._cond.notify_all()
        self._tell()
        with self._cond:
            # It may be just between two questions, and would not find out any more once nobody listens
            self._cond.wait_for(lambda: fp not in self._leaving, FAREWELL)
            self._leaving.pop(fp, None)
        self._sync()

    def is_leaving(self, fp: str) -> bool:
        with self._cond:
            return fp in self._leaving

    def told(self, fp: str) -> None:
        with self._cond:
            self._leaving.pop(fp, None)
            self._cond.notify_all()

    def devices(self) -> list[dict]:
        with self._cond:
            return [{"id": d["id"], "name": d["name"], "kind": d["kind"],
                     "online": d["id"] in self._peers and self._peers[d["id"]].online} for d in self.known.all()]

    def look_around(self) -> None:
        with self._cond:
            online = tuple(sorted(fp for fp, p in self._peers.items() if p.online))
            changed, self._online = online != self._online, online
        if changed:
            self._tell()

    # ------------------------------------------------------- copied here

    def note_local(self) -> None:
        self._newest = now()

    def local_change(self, sel: Selection) -> None:
        if not sel.mimes or sel.token:
            return
        self.note_local()
        if not self.running or not self.known.all():
            return
        copy = Copy() if self.clip.is_secret(sel) else self._read(sel)
        text = copy.data.get(TEXT)
        digest = hashlib.sha256(text).digest() if text else b""
        with self._cond:
            if digest and digest == self._last:
                return  # a clipboard manager put it there once more
            self._last, self._news = digest, copy or None
            if copy:
                self._copies.append(copy)
                self._seq += 1
                self._cond.notify_all()

    def _read(self, sel: Selection) -> Copy:
        """What others can use of it."""
        if URI_LIST in sel.mimes:
            if KDE_CUT in sel.mimes and self.clip.read(sel, KDE_CUT, 16) == b"1":
                return Copy()  # the files are about to be moved
            raw = self.clip.read(sel, URI_LIST, 4 << 20)
            files = [p for p in paths_of(raw or b"") if self.mount not in p.parents and p.exists()]
            if files:
                return Copy(files=files)
        data, lazy = {}, {}
        text = self.clip.read_text(sel, MAX_TEXT) if sel.pick(*TEXT_MIMES) else None
        if text:
            data[TEXT] = text.encode("utf-8", "replace")
            for mime in (HTML, RTF):
                raw = self.clip.read(sel, mime, 4 << 20) if mime in sel.mimes else None
                if raw:
                    data[mime] = raw
        if PNG in sel.mimes:
            lazy[PNG] = Once(lambda: self._image(sel))
        return Copy(data, lazy)

    def _image(self, sel: Selection) -> bytes:
        raw = self.clip.read(sel, PNG, MAX_IMAGE)
        if not raw:
            raise LookupError("something else was copied since")
        return raw

    def copy_of(self, copy_id: str) -> Copy:
        with self._cond:
            for copy in self._copies:
                if copy.id == copy_id:
                    return copy
        raise LookupError("no such copy")

    # ----------------------------------------------------- their questions

    def wait(self, dev: dict, after: int, gone: Callable[[], bool] = lambda: False) -> dict:
        """What is new for this device, as soon as something is."""
        end = time.monotonic() + WAIT
        with self._cond:
            peer = self._peers.setdefault(dev["id"], _Peer())
            peer.turn += 1
            turn = peer.turn
            peer.waiting += 1
            self._cond.notify_all()  # ends the one before
        self.look_around()
        try:
            with self._cond:
                while True:
                    clock = time.monotonic()
                    if peer.turn != turn or not self.running:
                        return {"seq": after, "wants": [], "bye": self.known.get(dev["id"]) is None}
                    # It does not know where we are (it or we have just started): tell it, no more than that
                    unknown = after < 0 or after > self._seq
                    news = None if unknown or self._seq == after else self._news
                    # An answer may have got lost with its connection
                    wants = [w for w in peer.wants.values() if clock - w.told_at > AGAIN]
                    if unknown or news is not None or wants or clock >= end:
                        for w in wants:
                            w.told_at = clock
                        break
                    if gone():
                        raise ConnectionAbortedError("it hung up")
                    self._cond.wait(min(end - clock, AGAIN if peer.wants else CHECK))
                seq = self._seq
            try:
                clip = news.describe() if news is not None else None
            except OSError:  # the files are gone
                clip = None
            return {"seq": seq, "clip": clip, "wants": [w.ask for w in wants]}
        finally:
            with self._cond:
                peer.waiting -= 1
                peer.last = time.monotonic()

    def _want(self, dev_id: str, **ask) -> _Want:
        with self._cond:
            peer = self._peers.get(dev_id)
            if peer is None or not peer.online:
                raise OSError(errno.EHOSTUNREACH, "that device is not there")
            want = _Want(**ask)
            peer.wants[want.ticket] = want
            self._cond.notify_all()
        return want

    def take_want(self, dev: dict, ticket: str) -> _Want:
        with self._cond:
            peer = self._peers.get(dev["id"])
            want = peer.wants.pop(ticket, None) if peer is not None else None
        if want is None:
            raise LookupError
        return want

    def _drop_want(self, dev_id: str, want: _Want) -> None:
        want.close()
        with self._cond:
            peer = self._peers.get(dev_id)
            if peer is not None:
                peer.wants.pop(want.ticket, None)

    # ---------------------------------------------------------- copied there

    def take(self, dev: dict, msg: dict) -> None:
        """Something was copied on a paired device."""
        at, copy_id = now() - max(0.0, float(msg.get("age") or 0.0)), str(msg.get("id") or "")
        data = {m: base64.b64decode(r) for m, r in (msg.get("data") or {}).items() if m in SHARED}
        types = {m: int(s) for m, s in (msg.get("types") or {}).items() if m in SHARED}
        files = [f for f in msg.get("files") or [] if isinstance(f, dict)][:1000]
        if not copy_id or at != at:
            raise ValueError("not a copy")
        with self._apply:
            if at <= self._newest:
                LOG.debug("%s: something newer was copied since", dev["name"])
                return
            try:
                content, what = self._offer_files(dev["id"], copy_id, files) if files else \
                    self._offer_types(dev["id"], copy_id, data, types)
                if not content:
                    return
                text = data.get(TEXT)
                with self._cond:
                    self._last = hashlib.sha256(text).digest() if text else b""
                    self._news, self._newest = None, at  # what was copied here before is no longer the newest
                self.clip.offer(content)
            except (OSError, ClipboardError) as exc:
                LOG.warning("The clipboard of %s: %s", dev["name"], exc)
                if self.on_notice is not None:
                    self.on_notice(f"What was copied on {dev['name']} cannot be pasted here: {exc}")
                raise ClipError(str(exc)) from exc
        LOG.info("The clipboard of %s: %s", dev["name"], "files" if files else what)
        if self.on_copy is not None:
            self.on_copy(dev["name"], what)

    def _offer_types(self, dev_id: str, copy_id: str, data: dict[str, bytes],
                     types: dict[str, int]) -> tuple[dict[str, Content], str]:
        def get(mime: str) -> Content:
            return data[mime] if mime in data else Once(lambda: self._fetch(dev_id, MAX_IMAGE, id=copy_id, kind="type",
                                                                            type=mime))

        content: dict[str, Content] = {}
        if PNG in types:
            image = get(PNG)
            content.update(image_content(PNG, image))
            if callable(image) and types[PNG] <= FETCH_NOW:
                threading.Thread(target=_quietly, args=(image,), name="clip-fetch", daemon=True).start()
        if TEXT in types:
            text = get(TEXT)
            content.update({m: text for m in TEXT_MIMES} if callable(text)
                           else text_content(text.decode("utf-8", "replace")))
            content.update({m: get(m) for m in (HTML, RTF) if m in types})
        return content, "text" if TEXT in types else "picture"

    def _offer_files(self, dev_id: str, copy_id: str, files: list[dict]) -> tuple[dict[str, Content], str]:
        if not clipfs.available():
            raise OSError(errno.ENOSYS, "the program fusermount3 (package fuse3) is missing")
        if self._fs is None:
            fs = clipfs.ClipFs(self.mount)
            fs.start()
            self._fs = fs
        entries: list[clipfs.Entry] = []
        used: set[str] = set()
        for n, f in enumerate(files):
            tree = _Tree(self, dev_id, copy_id, n)
            entry = tree.entry({**f, "path": str(f.get("name") or "")}, top=True)
            if entry is None:
                continue
            stem, dot, ext = entry.name.partition(".")
            k = 1
            while entry.name in used:
                k += 1
                entry.name = f"{stem} {k}{dot}{ext}"
            used.add(entry.name)
            entries.append(entry)
        if not entries:
            return {}, ""
        paths = self._fs.publish(copy_id, entries)
        content = files_content(paths, picture=sum(e.size for e in entries) <= FETCH_NOW)
        # A clipboard manager must not load it all just to have it in its history
        content[SECRET_MIME] = b"secret"
        return content, entries[0].name if len(entries) == 1 else f"{len(entries)} files"

    def _fetch(self, dev_id: str, limit: int, **ask) -> bytes:
        want = self._want(dev_id, **ask)
        try:
            return want.read_all(limit)
        finally:
            self._drop_want(dev_id, want)


class _Tree:
    """One copied file, or a copied folder: the list of what is in it is asked for once.

    Whoever copies a folder reads its files one after the other, and for a small file the question takes
    longer than the answer. So with each small one the next few are asked for as well."""

    AHEAD, SMALL = 16, 1 << 20

    def __init__(self, share: ClipShare, dev_id: str, copy_id: str, n: int) -> None:
        self._share, self._dev, self._ask = share, dev_id, {"id": copy_id, "n": n}
        self._lock = threading.Lock()
        self._by: Optional[dict[str, list[dict]]] = None
        self._small: list[str] = []
        self._place: dict[str, int] = {}
        self._early: OrderedDict[str, _Want] = OrderedDict()

    def entry(self, f: dict, top: bool = False) -> Optional[clipfs.Entry]:
        path = f["path"]
        if split_path(path) is None or (top and "/" in path):
            return None
        inner = "" if top else path
        entry = clipfs.Entry(path.rpartition("/")[2], max(0, int(f.get("size") or 0)), float(f.get("mtime") or 0),
                             bool(f.get("dir")))
        if entry.is_dir:
            entry.ls = lambda: self._inside(inner)
        else:
            entry.open = lambda offset: self._open(inner, offset)
        return entry

    def _inside(self, folder: str) -> Iterator[clipfs.Entry]:
        with self._lock:
            if self._by is None:
                self._load()
            files = (self._by or {}).get(folder, [])
        for f in files:
            entry = self.entry(f)
            if entry is not None:
                yield entry

    def _load(self) -> None:
        got = json.loads(self._share._fetch(self._dev, MAX_JSON * 4, kind="list", **self._ask))
        by: dict[str, list[dict]] = {}
        for f in (got.get("files") or [])[:MAX_LIST]:
            path = str(f.get("path") or "")
            by.setdefault(path.rpartition("/")[0], []).append({**f, "path": path})
            if not f.get("dir") and 0 < int(f.get("size") or 0) <= self.SMALL:
                self._place[path] = len(self._small)
                self._small.append(path)
        self._by = by

    def _want(self, path: str, offset: int = 0) -> _Want:
        return self._share._want(self._dev, kind="file", path=path, offset=offset, **self._ask)

    def _open(self, path: str, offset: int) -> "_Stream":
        with self._lock:
            want = self._early.pop(path, None)
            if want is not None and (offset or want.failed):
                self._share._drop_want(self._dev, want)
                want = None
            if want is None:
                want = self._want(path, offset)
            i = self._place.get(path)
            for p in self._small[i + 1:i + 1 + self.AHEAD] if i is not None and not offset else ():
                if p not in self._early:
                    self._early[p] = self._want(p)
            while len(self._early) > 2 * self.AHEAD:
                self._share._drop_want(self._dev, self._early.popitem(last=False)[1])
        return _Stream(self._share, self._dev, want)


class _Stream:
    def __init__(self, share: ClipShare, dev_id: str, want: _Want) -> None:
        self._share, self._dev, self._w = share, dev_id, want

    def read(self, n: int) -> bytes:
        return self._w.read(n)

    def close(self) -> None:
        self._share._drop_want(self._dev, self._w)


def _quietly(func: Callable[[], object]) -> None:
    try:
        func()
    except OSError as exc:
        LOG.debug("fetching a picture: %s", exc)
