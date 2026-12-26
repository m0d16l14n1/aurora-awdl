# SPDX-License-Identifier: GPL-2.0-only
"""Clean-room Handoff, Universal Clipboard, and BLE Continuity monitor over AWDL.

Provides two interoperable layers:
1. Apple-device interop (zero Apple ID required):
   - Passive BLE Continuity observer (`0x05` wake, `0x09`/`0x0A` AirPlay, `0x0C` Handoff
     clipboard/activity sequence events, `0x10` Nearby status).
   - Incoming URL & text handoff from iPhone/iPad/Mac shared over AWDL (`/Ask` `Items`
     or `.webloc` files) -> desktop clipboard + optional browser open.
   - Outgoing URL handoff to iPhone/iPad/Mac by sending a `.webloc` bookmark over AWDL.
2. Peer-to-peer Linux <-> Linux Handoff & Universal Clipboard over AWDL (`_aurora-handoff._tcp.local.`):
   - Syncs UTF-8 clipboard snippets and active URLs over TLS on `awdl0` between computers that
     prove to each other that they know the same passphrase, with loop suppression.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import plistlib
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from typing import BinaryIO, Callable, Optional

from .awdl import ensure_interface_up, ensure_peer_neighbor
from .ble import (
    BlueZWakeListener,
    ContinuityFrame,
    HandoffFrame,
    NearbyInfoFrame,
    decode_continuity_frame,
)
from .http_proto import ShareClient, generate_self_signed_cert
from .mdns import HANDOFF_SERVICE, LinkLocalMdns, ServiceRecord
from .names import dns_label

LOG = logging.getLogger(__name__)

HANDOFF_DEFAULT_PORT = 8774
MAX_CLIPBOARD_BYTES = 1024 * 1024
MAX_PEERS = 32


# ---------------------------------------------------------------- desktop clipboard helpers


def get_clipboard_text() -> str:
    """Read current desktop clipboard UTF-8 text (KDE Klipper, Wayland wl-paste, or xclip)."""
    for cmd in (
        ["qdbus6", "org.kde.klipper", "/klipper", "getClipboardContents"],
        ["qdbus", "org.kde.klipper", "/klipper", "getClipboardContents"],
        ["wl-paste", "--no-newline"],
        ["xclip", "-o", "-selection", "clipboard"],
    ):
        if shutil.which(cmd[0]):
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                                      timeout=2, check=False)
                if proc.returncode == 0:
                    return proc.stdout
            except (OSError, subprocess.SubprocessError):
                pass
    return ""


def set_clipboard_text(text: str) -> bool:
    """Write UTF-8 text to the desktop clipboard (KDE Klipper, wl-copy, or xclip)."""
    for cmd, use_stdin in (
        (["qdbus6", "org.kde.klipper", "/klipper", "setClipboardContents", text], False),
        (["qdbus", "org.kde.klipper", "/klipper", "setClipboardContents", text], False),
        (["wl-copy"], True),
        (["xclip", "-i", "-selection", "clipboard"], True),
    ):
        if shutil.which(cmd[0]):
            try:
                proc = subprocess.run(
                    cmd,
                    input=text if use_stdin else None,
                    capture_output=True,
                    text=True,
                    timeout=2,
                    check=False,
                )
                if proc.returncode == 0:
                    return True
            except (OSError, subprocess.SubprocessError):
                pass
    return False


def open_url(url: str) -> bool:
    """Open an http(s) URL in the user's default browser."""
    if not url.startswith(("http://", "https://")):
        return False
    opener = shutil.which("xdg-open")
    if not opener:
        return False
    try:
        subprocess.Popen([opener, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except OSError:
        return False


# ---------------------------------------------------------------- URL / .webloc handoff


def build_webloc_bytes(url: str) -> bytes:
    """Encode a standard `.webloc` XML property list bookmark for sending URLs to Apple devices."""
    return plistlib.dumps({"URL": url}, fmt=plistlib.FMT_XML)


def parse_webloc_bytes(data: bytes) -> Optional[str]:
    """Extract the URL from a binary or XML `.webloc` property list."""
    try:
        obj = plistlib.loads(data)
    except Exception:
        return None
    if isinstance(obj, dict) and isinstance(obj.get("URL"), str):
        return obj["URL"]
    return None


def extract_handoff_items(items: list[dict]) -> list[tuple[str, str]]:
    """Extract (kind, value) pairs from incoming AWDL `/Ask` `Items` entries."""
    out: list[tuple[str, str]] = []
    for item in items:
        if isinstance(item, str):
            kind = "url" if item.startswith(("http://", "https://")) else "text"
            out.append((kind, item))
        elif isinstance(item, dict):
            url = item.get("URL") or item.get("url")
            if isinstance(url, str) and url:
                out.append(("url", url))
                continue
            text = item.get("String") or item.get("Text") or item.get("Title")
            if isinstance(text, str) and text:
                kind = "url" if text.startswith(("http://", "https://")) else "text"
                out.append((kind, text))
    return out


def apply_incoming_items(items: list[dict], sender: str = "", auto_open: bool = False) -> list[tuple[str, str]]:
    """Copy incoming URL/text handoff items to clipboard and optionally open URLs."""
    extracted = extract_handoff_items(items)
    for kind, val in extracted:
        LOG.info("Handoff %s from %s: %s", kind, sender or "peer", val[:120])
        set_clipboard_text(val)
        if auto_open and kind == "url":
            open_url(val)
    return extracted


def push_url_over_awdl(
    client: ShareClient,
    url: str,
    title: str = "Link",
) -> dict:
    """Send a URL as a `.webloc` file to an Apple or Linux AWDL peer."""
    safe_title = "".join(c if c.isalnum() or c in " -_." else "_" for c in title).strip() or "Link"
    with tempfile.TemporaryDirectory(prefix="aurora-webloc-") as tmp:
        webloc = Path(tmp) / f"{safe_title[:64]}.webloc"
        webloc.write_bytes(build_webloc_bytes(url))
        return client.send_files([webloc])


# ---------------------------------------------------------------- BLE Continuity monitor


@dataclass(frozen=True)
class ContinuityEvent:
    """Summarized event decoded from a nearby device's BLE Continuity frame."""

    kind: str
    tlv_type: int
    summary: str
    clipboard_ready: bool = False
    sequence: int = 0
    raw_hex: str = ""
    timestamp: float = 0.0


def summarize_continuity_frame(frame: ContinuityFrame) -> ContinuityEvent:
    """Decode and format a BLE Continuity TLV into a human-readable ContinuityEvent."""
    decoded = decode_continuity_frame(frame)
    now = time.time()
    if isinstance(decoded, HandoffFrame):
        tag = "clipboard-staged" if decoded.clipboard_ready else "activity"
        return ContinuityEvent(
            kind="handoff",
            tlv_type=frame.tlv_type,
            summary=f"{tag} seq=0x{decoded.sequence:04x} tag=0x{decoded.auth_tag:02x}",
            clipboard_ready=decoded.clipboard_ready,
            sequence=decoded.sequence,
            raw_hex=frame.payload.hex(),
            timestamp=now,
        )
    if isinstance(decoded, NearbyInfoFrame):
        return ContinuityEvent(
            kind="nearby-info",
            tlv_type=frame.tlv_type,
            summary=f"activity=0x{decoded.activity_level:x} status=0x{decoded.status_flags:x} data=0x{decoded.data_flags:02x}",
            raw_hex=frame.payload.hex(),
            timestamp=now,
        )
    return ContinuityEvent(
        kind=frame.kind,
        tlv_type=frame.tlv_type,
        summary=f"{len(frame.payload)} bytes ({frame.payload[:8].hex()})",
        raw_hex=frame.payload.hex(),
        timestamp=now,
    )


class ContinuityMonitor:
    """Passive BLE Continuity observer (detects nearby Handoff, Clipboard, AirPlay, Nearby)."""

    def __init__(
        self,
        adapter_index: int = 0,
        on_event: Optional[Callable[[ContinuityEvent], None]] = None,
    ) -> None:
        self.adapter_index = adapter_index
        self.on_event = on_event
        self._seen: dict[tuple[int, bytes], float] = {}
        self._listener = BlueZWakeListener(
            adapter_index=adapter_index,
            on_continuity=self._on_frame,
        )

    def _on_frame(self, frame: ContinuityFrame) -> None:
        now = time.monotonic()
        key = (frame.tlv_type, frame.payload)
        if now - self._seen.get(key, 0.0) < 3.0:
            return
        if len(self._seen) >= 512:  # every device nearby sends a new payload every few seconds
            self._seen = {k: t for k, t in self._seen.items() if now - t < 3.0}
        self._seen[key] = now
        ev = summarize_continuity_frame(frame)
        if self.on_event is not None:
            self.on_event(ev)

    def start(self) -> bool:
        return self._listener.start()

    def stop(self) -> None:
        self._listener.stop()


# ---------------------------------------------------------------- AWDL peer-to-peer Handoff & Clipboard


# The conversation, one JSON object a line, inside TLS:
#   sender:   {"nonce"}
#   receiver: {"nonce", "proof"}    the sender says nothing more to one that can't prove itself
#   sender:   {"payload", "proof"}
# A proof covers both nonces (it is no use a second time) and the certificate this connection is
# encrypted with (it is no use to somebody in the middle, whose certificate is another one).
PROTOCOL = "2"
_MAX_LINE = MAX_CLIPBOARD_BYTES * 6 + 4096  # a character may take six bytes in JSON


def _passphrase_key(passphrase: str) -> bytes:
    """Slow on purpose: a stranger can ask for a proof and then try passphrases against it."""
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=b"aurora-handoff-2", n=2**14, r=8, p=1)


def _proof(key: bytes, who: str, nonces: tuple[str, str], cert: bytes, payload: bytes = b"") -> str:
    parts = (who.encode(), nonces[0].encode(), nonces[1].encode(), hashlib.sha256(cert).digest(), payload)
    msg = b"".join(len(part).to_bytes(4, "big") + part for part in parts)
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _payload_bytes(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _write_line(tls: ssl.SSLSocket, value: dict) -> None:
    tls.sendall(json.dumps(value).encode("utf-8") + b"\n")


def _read_line(lines: BinaryIO, limit: int = 4096) -> dict:
    line = lines.readline(limit + 1)
    if not line.endswith(b"\n"):
        raise ValueError("the message is cut off or too long")
    value = json.loads(line)
    if not isinstance(value, dict):
        raise ValueError("not a message of ours")
    return value


class HandoffPeerService:
    """Peer-to-peer Universal Clipboard & URL Handoff service over TLS on AWDL."""

    def __init__(
        self,
        ifname: str = "awdl0",
        name: Optional[str] = None,
        port: int = HANDOFF_DEFAULT_PORT,
        passphrase: str = "",
        cert_dir: Optional[Path] = None,
        on_clipboard: Optional[Callable[[str, str], None]] = None,
        on_url: Optional[Callable[[str, str], None]] = None,
        poll_clipboard: bool = True,
    ) -> None:
        self.ifname = ifname
        if not passphrase:
            # Anyone can announce this service: without one, every stranger nearby gets what is copied
            raise ValueError("a passphrase is needed, the same on both computers")
        self.name = name or socket.gethostname()
        self.port = port
        self._key = _passphrase_key(passphrase)
        self.cert_dir = cert_dir
        self.on_clipboard = on_clipboard
        self.on_url = on_url
        self.poll_clipboard = poll_clipboard

        self.instance_id = secrets.token_hex(6)
        self.actual_port = port
        self._tmp_cert: Optional[tempfile.TemporaryDirectory] = None
        self._sock: Optional[socket.socket] = None
        self._mdns: Optional[LinkLocalMdns] = None
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._last_clip_hash = ""
        self._free_conns = threading.BoundedSemaphore(8)

    def start(self) -> None:
        info = ensure_interface_up(self.ifname)
        if info is None:
            raise RuntimeError(f"{self.ifname} is not available")
        cert_dir = self.cert_dir
        if cert_dir is None:
            self._tmp_cert = tempfile.TemporaryDirectory(prefix="aurora-handoff-tls-")
            cert_dir = Path(self._tmp_cert.name)
        cert_path, key_path = generate_self_signed_cert(cert_dir, self.name)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(cert_path), str(key_path))
        self._cert = ssl.PEM_cert_to_DER_cert(cert_path.read_text(encoding="ascii"))

        srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((info.ipv6_link_local, self.port, 0, info.ifindex))
        srv.listen(16)
        srv.settimeout(0.5)
        self._sock = srv
        self._ssl_ctx = ctx
        self._info = info
        self.actual_port = int(srv.getsockname()[1])

        self._stop.clear()
        accept_t = threading.Thread(target=self._accept_loop, name="handoff-accept", daemon=True)
        accept_t.start()
        self._threads.append(accept_t)

        host_label = dns_label(self.name)
        self._mdns = LinkLocalMdns(
            ifname=info.name,
            host_label=host_label,
            ipv6=info.ipv6_link_local,
            on_source=lambda ip: ensure_peer_neighbor(info.name, ip, register=False),
            browse_services=(HANDOFF_SERVICE,),
            on_service=self._on_service,
        )
        self._mdns.register_service(
            HANDOFF_SERVICE,
            self.instance_id,
            self.actual_port,
            txt={"name": self.name, "auth": "1", "v": PROTOCOL},
        )
        self._mdns.start()

        browse_t = threading.Thread(target=self._browse_loop, name="handoff-browse", daemon=True)
        browse_t.start()
        self._threads.append(browse_t)

        if self.poll_clipboard:
            clip_t = threading.Thread(target=self._clipboard_loop, name="handoff-clip", daemon=True)
            clip_t.start()
            self._threads.append(clip_t)

        LOG.info("Handoff peer service listening on [%s%%%s]:%d as %s",
                 info.ipv6_link_local, info.name, self.actual_port, self.name)

    def stop(self) -> None:
        self._stop.set()
        if self._mdns is not None:
            self._mdns.stop()
            self._mdns = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        for t in self._threads:
            t.join(timeout=2.0)
        self._threads.clear()
        if self._tmp_cert is not None:
            self._tmp_cert.cleanup()
            self._tmp_cert = None

    def peers(self) -> list[ServiceRecord]:
        """The other computers that are there now, the ones heard last first."""
        mdns = self._mdns
        found = [] if mdns is None else [
            rec for rec in mdns.services(HANDOFF_SERVICE)
            if rec.instance != self.instance_id and rec.txt.get("v") == PROTOCOL]
        return sorted(found, key=lambda rec: rec.last_seen, reverse=True)[:MAX_PEERS]

    def _on_service(self, rec: ServiceRecord) -> None:
        if rec.instance != self.instance_id and rec.ipv6:
            ensure_peer_neighbor(self._info.name, rec.ipv6)

    def _browse_loop(self) -> None:
        while not self._stop.wait(2.0):
            mdns = self._mdns
            if mdns is not None:
                mdns.send_query(HANDOFF_SERVICE)

    def _accept_loop(self) -> None:
        sock = self._sock
        assert sock is not None
        while not self._stop.is_set():
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                if self._stop.wait(0.2):  # stop() closed it
                    break
                LOG.debug("Handoff accept: %s", exc)  # too many open files, say: that passes
                continue
            if not self._free_conns.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=self._handle_conn, args=(conn, addr[0]), daemon=True).start()

    def _handle_conn(self, raw_sock: socket.socket, remote_ip: str) -> None:
        try:
            self._read_message(raw_sock, remote_ip)
        except Exception as exc:
            LOG.warning("Handoff message from %s: %s", remote_ip, exc)
        finally:
            raw_sock.close()
            self._free_conns.release()

    def _read_message(self, raw_sock: socket.socket, remote_ip: str) -> None:
        raw_sock.settimeout(5.0)
        try:
            with self._ssl_ctx.wrap_socket(raw_sock, server_side=True) as tls, tls.makefile("rb") as lines:
                nonces = (str(_read_line(lines).get("nonce", "")), secrets.token_hex(16))
                _write_line(tls, {"nonce": nonces[1], "proof": _proof(self._key, "receiver", nonces, self._cert)})
                msg = _read_line(lines, _MAX_LINE)
        except (OSError, ValueError) as exc:
            LOG.debug("Handoff incoming from %s failed: %s", remote_ip, exc)
            return
        body = msg.get("payload")
        if not isinstance(body, dict):
            return
        expected = _proof(self._key, "sender", nonces, self._cert, _payload_bytes(body))
        if not hmac.compare_digest(str(msg.get("proof", "")).encode(), expected.encode()):
            LOG.warning("Handoff message from %s rejected: it has another passphrase", remote_ip)
            return
        sender = str(body.get("sender") or remote_ip)
        kind = str(body.get("kind") or "")
        text = str(body.get("text") or "")
        if kind == "clipboard" and text:
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            self._last_clip_hash = digest
            LOG.info("Universal Clipboard from %s (%d chars)", sender, len(text))
            if self.on_clipboard is not None:
                self.on_clipboard(text, sender)
            else:
                set_clipboard_text(text)
        elif kind == "url" and text:
            LOG.info("Handoff URL from %s: %s", sender, text)
            if self.on_url is not None:
                self.on_url(text, sender)
            else:
                set_clipboard_text(text)
                open_url(text)

    def broadcast(self, kind: str, text: str) -> int:
        """Push a clipboard or URL update to all discovered AWDL handoff peers."""
        if len(text.encode("utf-8")) > MAX_CLIPBOARD_BYTES:
            return 0
        payload = {"sender": self.name, "kind": kind, "text": text, "ts": int(time.time())}
        sent = 0
        for peer in self.peers():
            if not peer.ipv6:
                continue
            if self._send_to(peer.ipv6, peer.port, payload):
                sent += 1
        return sent

    def _send_to(self, ipv6: str, port: int, payload: dict) -> bool:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # the proof says who it is, and covers the certificate
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as raw:
                raw.settimeout(4.0)
                raw.connect((ipv6, port, 0, self._info.ifindex))
                with ctx.wrap_socket(raw, server_hostname=ipv6) as tls, tls.makefile("rb") as lines:
                    cert = tls.getpeercert(binary_form=True) or b""
                    mine = secrets.token_hex(16)
                    _write_line(tls, {"nonce": mine})
                    answer = _read_line(lines)
                    nonces = (mine, str(answer.get("nonce", "")))
                    expected = _proof(self._key, "receiver", nonces, cert)
                    if not hmac.compare_digest(str(answer.get("proof", "")).encode(), expected.encode()):
                        LOG.warning("%s has another passphrase: nothing sent", ipv6)
                        return False
                    _write_line(tls, {"payload": payload, "proof": _proof(
                        self._key, "sender", nonces, cert, _payload_bytes(payload))})
            return True
        except (OSError, ValueError) as exc:
            LOG.debug("Handoff send to [%s]:%d failed: %s", ipv6, port, exc)
            return False

    def _clipboard_loop(self) -> None:
        initial = get_clipboard_text()
        if initial:
            self._last_clip_hash = hashlib.sha256(initial.encode("utf-8")).hexdigest()
        while not self._stop.wait(1.0):
            cur = get_clipboard_text()
            if not cur:
                continue
            digest = hashlib.sha256(cur.encode("utf-8")).hexdigest()
            if digest != self._last_clip_hash:
                self._last_clip_hash = digest
                n = self.broadcast("clipboard", cur)
                if n:
                    LOG.info("Synced clipboard (%d chars) to %d AWDL peer(s)", len(cur), n)
