# SPDX-License-Identifier: GPL-2.0-only
"""Shared clipboard: who may take part, and how one device talks to another.

Every device makes itself a certificate once. Two devices are paired when each has the other's: all
later connections are TLS with both certificates pinned, so nobody else can read the clipboard, set it,
or take the place of a paired device.

Pairing works like Bluetooth's numeric comparison. The joining device commits to a random number before
it sees the other's, then both show six digits made from both certificates and both numbers. Somebody in
the middle, who has to pass on certificates of their own, gets the same digits on both screens in one
of a million tries, and each try is one that both users look at.

The helper for macOS uses this file too: standard library only, and nothing newer than Python 3.9.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import logging
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import threading
import time
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .clipcopy import CHUNK, ClipError

LOG = logging.getLogger(__name__)

CLIP_SERVICE = "_aurora-clip._tcp.local."
CLIP_PORT = 8774
MAX_JSON = 8 * 1024 * 1024
PAIR_ANSWER_TIMEOUT = 120.0

_NO_CHECK_TIME = 0x200000  # X509_V_FLAG_NO_CHECK_TIME: the certificate is pinned, clocks may be wrong
_PARTIAL_CHAIN = 0x80000


def fingerprint(pem: str) -> str:
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def _write_private(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(str(tmp), str(path))


class Identity:
    """This device's certificate and key."""

    def __init__(self, folder: Path) -> None:
        self.dir = Path(folder)
        self.cert_path = self.dir / "cert.pem"
        self.key_path = self.dir / "key.pem"
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not (self.cert_path.exists() and self.key_path.exists()):
            self._make()
        self.pem = self.cert_path.read_text(encoding="ascii")
        self.fp = fingerprint(self.pem)

    def _make(self) -> None:
        old = os.umask(0o077)
        try:
            done = subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                 "-days", "7300", "-subj", "/CN=aurora-clip", "-keyout", str(self.key_path), "-out",
                 str(self.cert_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
        finally:
            os.umask(old)
        if done.returncode != 0 or not self.cert_path.exists():
            raise ClipError("openssl could not make a certificate: " + done.stderr.decode("utf-8", "replace")[-300:])


class Devices:
    """The paired devices, by the fingerprint of their certificate. Other programs of ours may change the
    file too (one pairs, another shares), so it is read again whenever it is not the one we know."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self._stamp: object = None
        self._all: Dict[str, dict] = {}

    def _load(self) -> None:
        try:
            st = self.path.stat()
        except OSError:
            self._stamp, self._all = None, {}
            return
        stamp = (st.st_ino, st.st_mtime_ns, st.st_size)
        if stamp == self._stamp:
            return
        self._stamp, self._all = stamp, {}
        try:
            for d in json.loads(self.path.read_text(encoding="utf-8")):
                if isinstance(d, dict) and d.get("id") and d.get("cert"):
                    self._all[str(d["id"])] = {"name": "", "kind": "", **d}
        except (OSError, ValueError, TypeError) as exc:
            LOG.warning("%s cannot be read: %s", self.path, exc)

    def _save(self) -> None:
        _write_private(self.path, json.dumps(list(self._all.values()), indent=1))
        st = self.path.stat()
        self._stamp = (st.st_ino, st.st_mtime_ns, st.st_size)

    def all(self) -> List[dict]:
        with self._lock:
            self._load()
            return [dict(d) for d in self._all.values()]

    def get(self, fp: str) -> Optional[dict]:
        with self._lock:
            self._load()
            d = self._all.get(fp)
            return dict(d) if d else None

    def add(self, fp: str, name: str, kind: str, cert: str, **more) -> dict:
        with self._lock:
            self._load()
            self._all[fp] = {"id": fp, "name": name, "kind": kind, "cert": cert, "added": int(time.time()), **more}
            self._save()
            return dict(self._all[fp])

    def update(self, fp: str, **more) -> None:
        with self._lock:
            self._load()
            d = self._all.get(fp)
            if d is not None and any(d.get(k) != v for k, v in more.items()):
                d.update(more)
                self._save()

    def remove(self, fp: str) -> bool:
        with self._lock:
            self._load()
            if self._all.pop(fp, None) is None:
                return False
            self._save()
            return True


def _pin(ctx: ssl.SSLContext, pems: Sequence[str]) -> None:
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if pems:
        ctx.load_verify_locations(cadata="\n".join(pems))
    for flag in (_NO_CHECK_TIME, _PARTIAL_CHAIN):
        try:
            ctx.verify_flags = ssl.VerifyFlags(int(ctx.verify_flags) | flag)
        except (ValueError, ssl.SSLError):
            LOG.debug("this TLS library does not know flag %#x", flag)


def server_context(me: Identity, pems: Sequence[str]) -> ssl.SSLContext:
    """A caller may come without a certificate, which is good for pairing only. One with a certificate
    that is not among ours does not get through the handshake."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(me.cert_path), str(me.key_path))
    _pin(ctx, pems)
    ctx.verify_mode = ssl.CERT_OPTIONAL
    return ctx


def client_context(me: Optional[Identity], pem: str = "") -> ssl.SSLContext:
    """To one paired device; without its certificate, to one that is still to be paired."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED if pem else ssl.CERT_NONE
    if me is not None and pem:
        ctx.load_cert_chain(str(me.cert_path), str(me.key_path))
    _pin(ctx, [pem] if pem else [])
    return ctx


# An address: (host, port) or (host, port, interface name) for a link-local one
Address = Tuple[object, ...]


def dial(addr: Address, ctx: ssl.SSLContext, timeout: float = 5.0) -> ssl.SSLSocket:
    host, port = str(addr[0]), int(addr[1])  # type: ignore[call-overload]
    ifname = str(addr[2]) if len(addr) > 2 and addr[2] else ""
    if ifname:
        raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        try:
            raw.connect((host, port, 0, socket.if_nametoindex(ifname)))
        except OSError:
            raw.close()
            raise
    else:
        raw = socket.create_connection((host, port), timeout=timeout)
    try:
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return ctx.wrap_socket(raw, server_hostname="aurora-clip")
    except (OSError, ValueError):
        raw.close()
        raise


class Reply:
    """An answer that is still coming. read() until b"", then close()."""

    def __init__(self, conn: http.client.HTTPConnection, resp: http.client.HTTPResponse) -> None:
        self._conn = conn
        self._resp = resp
        self.status = resp.status
        self.headers = resp.headers

    def read(self, n: int = -1) -> bytes:
        try:
            return self._resp.read(n) if n >= 0 else self._resp.read()
        except http.client.HTTPException as exc:
            raise OSError(str(exc)) from exc

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "Reply":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


def request(addrs: Sequence[Address], ctx: ssl.SSLContext, method: str, path: str, body=None,
            headers: Optional[dict] = None, timeout: float = 15.0, connect_timeout: float = 4.0,
            on_open: Optional[Callable[[Address, ssl.SSLSocket], None]] = None) -> Reply:
    """One request to the first of the addresses that answers. OSError if none does."""
    last: OSError = OSError("no address")
    for addr in addrs:
        try:
            sock = dial(addr, ctx, connect_timeout)
        except OSError as exc:
            last = exc
            continue
        sock.settimeout(timeout)
        conn = http.client.HTTPConnection("aurora-clip", timeout=timeout, blocksize=CHUNK)
        conn.sock = sock
        if on_open is not None:
            on_open(addr, sock)
        try:
            conn.request(method, path, body=body, headers={"Connection": "close", **(headers or {})})
            return Reply(conn, conn.getresponse())
        except (OSError, http.client.HTTPException) as exc:
            conn.close()
            raise OSError(str(exc) or type(exc).__name__) from exc
    raise last


def call(addrs: Sequence[Address], ctx: ssl.SSLContext, method: str, path: str, msg: Optional[dict] = None,
         timeout: float = 15.0, on_open: Optional[Callable[[Address, ssl.SSLSocket], None]] = None) -> dict:
    """A request with a JSON message each way."""
    raw = json.dumps(msg).encode("utf-8") if msg is not None else None
    with request(addrs, ctx, method, path, raw, {"Content-Type": "application/json"}, timeout, on_open=on_open) as r:
        data = r.read(MAX_JSON)
        if r.status >= 300:
            why = data[:200].decode("utf-8", "replace").strip()
            raise ClipError(why or "the other device answered %d" % r.status, r.status)
    if not data:
        return {}
    try:
        out = json.loads(data.decode("utf-8"))
    except ValueError as exc:
        raise ClipError("unreadable answer") from exc
    return out if isinstance(out, dict) else {}


# ------------------------------------------------------------------ pairing


def commitment(nonce: str) -> str:
    return hashlib.sha256(b"aurora-clip-pair\0" + nonce.encode("ascii", "replace")).hexdigest()


def code_for(join_cert: str, host_cert: str, join_nonce: str, host_nonce: str) -> str:
    """The six digits both sides show."""
    h = hashlib.sha256(b"aurora-clip-code\0")
    for part in (fingerprint(join_cert), fingerprint(host_cert), join_nonce, host_nonce):
        h.update(part.encode("ascii", "replace") + b"\0")
    return "%06d" % (int.from_bytes(h.digest()[:8], "big") % 1000000)


def clean_name(name: object, fallback: str = "Unnamed device") -> str:
    text = "".join(c for c in str(name or "") if c.isprintable()).strip()
    return text[:63] or fallback


def check_cert(pem: object) -> str:
    """One certificate and nothing else, or ClipError."""
    text = str(pem or "")
    if len(text) > 8192 or text.count("-----BEGIN") != 1 or "BEGIN CERTIFICATE" not in text:
        raise ClipError("that is not a certificate")
    try:
        client_context(None, text)
        return ssl.DER_cert_to_PEM_cert(ssl.PEM_cert_to_DER_cert(text))
    except (ValueError, ssl.SSLError) as exc:
        raise ClipError("that is not a certificate") from exc


class Joiner:
    """The side that asks. start() gives the digits; confirm() once its user has compared them."""

    def __init__(self, me: Identity, name: str, kind: str, addrs: Sequence[Address], port: int = 0) -> None:
        self.me, self.name, self.kind, self.addrs, self.port = me, name, kind, list(addrs), port
        self.code = self.peer_name = self.peer_kind = self._cert = self._session = ""

    def start(self) -> str:
        ctx, nonce = client_context(None), secrets.token_hex(16)
        r = call(self.addrs, ctx, "POST", "/pair/1", {
            "name": self.name, "kind": self.kind, "cert": self.me.pem, "commit": commitment(nonce), "port": self.port})
        self._cert, theirs = check_cert(r.get("cert")), str(r.get("nonce") or "")
        self.peer_name = clean_name(r.get("name"))
        self.peer_kind = str(r.get("kind") or "linux")[:16]
        self._session = str(r.get("session") or "")
        if len(theirs) != 32 or fingerprint(self._cert) == self.me.fp:
            raise ClipError("the other device does not know how to pair")
        call(self.addrs, ctx, "POST", "/pair/2", {"session": self._session, "nonce": nonce})
        self.code = code_for(self.me.pem, self._cert, nonce, theirs)
        return self.code

    def confirm(self, same: bool, store: Devices) -> bool:
        """True once both users said that the digits are the same; the other device is stored then."""
        r = call(self.addrs, client_context(None), "POST", "/pair/3", {"session": self._session, "ok": bool(same)},
                 timeout=PAIR_ANSWER_TIMEOUT + 10)
        if not (same and r.get("ok") is True):
            return False
        store.add(fingerprint(self._cert), self.peer_name, self.peer_kind, cert=self._cert,
                  addr=[str(self.addrs[0][0]), int(self.addrs[0][1])] if len(self.addrs[0]) < 3 else None)  # type: ignore[call-overload]
        return True


class PairHost:
    """The side that is asked. It answers only while its user has the pairing window open, one device at a
    time. on_request(name, kind, code) shows the digits; the user's answer comes back through answer()."""

    MAX_TRIES = 10  # per opening of the window

    def __init__(self, me: Identity, name: Callable[[], str], store: Devices,
                 on_request: Callable[[str, str, str], None], on_paired: Callable[[dict], None],
                 on_end: Callable[[str], None]) -> None:
        self.me, self.name, self.store = me, name, store
        self.on_request, self.on_paired, self.on_end = on_request, on_paired, on_end
        self._lock = threading.Lock()
        self._until = 0.0
        self._tries = 0
        self._now: Optional[dict] = None

    @property
    def open(self) -> bool:
        return time.monotonic() < self._until

    def set_open(self, seconds: float) -> None:
        with self._lock:
            self._until = time.monotonic() + seconds if seconds > 0 else 0.0
            self._tries = 0
            if seconds <= 0 and self._now is not None:
                self._now["mine"] = False
                self._now["done"].set()

    def answer(self, same: bool) -> bool:
        """The user has compared the digits."""
        with self._lock:
            now = self._now
            if now is None or not now.get("code") or now["mine"] is not None:
                return False
            now["mine"] = bool(same)
            now["done"].set()
            return True

    def _session(self, msg: dict) -> dict:
        now = self._now
        if now is None or not hmac.compare_digest(str(msg.get("session") or "").encode(), now["session"].encode()):
            raise ClipError("that pairing is over")
        return now

    def handle(self, step: str, msg: dict, remote: str) -> dict:
        """One of the joining device's three requests."""
        if step == "1":
            return self._first(msg, remote)
        if step == "2":
            with self._lock:
                now = self._session(msg)
                nonce = str(msg.get("nonce") or "")
                if now.get("code") or len(nonce) != 32 or not hmac.compare_digest(commitment(nonce), now["commit"]):
                    self._now = None
                    raise ClipError("that pairing is over")
                now["code"] = code_for(now["cert"], self.me.pem, nonce, now["nonce"])
            self.on_request(now["name"], now["kind"], now["code"])
            return {}
        if step == "3":
            return self._third(msg)
        raise ClipError("unknown step")

    def _first(self, msg: dict, remote: str) -> dict:
        cert = check_cert(msg.get("cert"))
        commit = str(msg.get("commit") or "")
        port = msg.get("port")
        if len(commit) != 64 or fingerprint(cert) == self.me.fp:
            raise ClipError("bad request")
        with self._lock:
            if not self.open:
                raise ClipError("open “Pair a Mac” on the other device first")
            if self._now is not None and time.monotonic() < self._now["until"]:
                raise ClipError("the other device is busy pairing")
            self._tries += 1
            if self._tries > self.MAX_TRIES:
                self._until = 0.0
                raise ClipError("too many attempts: open the pairing window again")
            self._now = {"session": secrets.token_hex(16), "nonce": secrets.token_hex(16), "cert": cert,
                         "commit": commit, "name": clean_name(msg.get("name")),
                         "kind": str(msg.get("kind") or "linux")[:16], "code": "", "mine": None,
                         "port": port if isinstance(port, int) and 0 < port < 65536 else 0, "remote": remote,
                         "until": time.monotonic() + PAIR_ANSWER_TIMEOUT, "done": threading.Event()}
            now = self._now
        return {"session": now["session"], "nonce": now["nonce"], "cert": self.me.pem, "name": self.name(),
                "kind": "linux"}

    def _third(self, msg: dict) -> dict:
        with self._lock:
            now = self._session(msg)
            if not now["code"]:
                raise ClipError("that pairing is over")
        theirs = msg.get("ok") is True
        if theirs:
            now["done"].wait(max(0.0, now["until"] - time.monotonic()))
        with self._lock:
            if self._now is not now:
                raise ClipError("that pairing is over")
            self._now = None
            ok = theirs and now["mine"] is True
        if ok:
            dev = self.store.add(fingerprint(now["cert"]), now["name"], now["kind"], cert=now["cert"])
            self.on_paired(dev)
        else:
            self.on_end("The other device said no" if not theirs else "Not paired")
        return {"ok": ok}
