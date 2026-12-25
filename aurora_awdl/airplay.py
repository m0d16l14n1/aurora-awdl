# SPDX-License-Identifier: GPL-2.0-only
"""Clean-room AirPlay discovery, media casting, and peer-to-peer receiver over AWDL and LAN.

Supports:
- Discovering `_airplay._tcp.local.` and `_raop._tcp.local.` targets over both `awdl0`
  (peer-to-peer Wi-Fi) and regular LAN interfaces (via `avahi-browse` when available).
- Querying `/server-info`, casting photos (`PUT /photo`), casting URLs or local video files
  (`POST /play` backed by a local HTTP Range media server), and controlling playback
  (`/scrub`, `/rate`, `/stop`, `/playback-info`).
- Advertising a peer-to-peer AirPlay photo/URL receiver over `awdl0` with optional BLE
  target proximity beacon (TLV type 0x09).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import http.client
from http.server import BaseHTTPRequestHandler
import logging
import mimetypes
import os
from pathlib import Path
import plistlib
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time
import urllib.parse
from typing import Callable, Optional

from .awdl import ensure_interface_up, ensure_peer_neighbor, get_interface_info
from .ble import AirPlayTargetBeacon, BlueZAdvertiser
from .http_proto import LocalHTTPServer
from .mdns import (
    AIRPLAY_SERVICE,
    RAOP_SERVICE,
    LinkLocalMdns,
    ServiceRecord,
)
from .names import dns_label

LOG = logging.getLogger(__name__)

AIRPLAY_DEFAULT_PORT = 7000
MAX_PHOTO = 128 * 1024 * 1024
MAX_COMMAND = 256 * 1024
DISK_RESERVE = 512 * 1024 * 1024
CLIENT_TIMEOUT = 60.0
PHOTO_EXTENSIONS = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".bmp"}


@dataclass
class AirPlayTarget:
    """A discovered AirPlay receiver (on AWDL or LAN)."""

    name: str
    host: str
    port: int
    ipv6: str = ""
    ipv4: str = ""
    ifname: str = ""
    model: str = ""
    device_id: str = ""
    features: str = ""
    srcvers: str = ""
    txt: dict[str, str] = field(default_factory=dict)

    @property
    def address(self) -> str:
        return self.ipv6 or self.ipv4

    @property
    def is_ipv6(self) -> bool:
        return bool(self.ipv6)

    def display_addr(self) -> str:
        if self.ipv6:
            zone = f"%{self.ifname}" if self.ipv6.startswith("fe80") and self.ifname else ""
            return f"[{self.ipv6}{zone}]:{self.port}"
        return f"{self.ipv4}:{self.port}"


def target_from_record(rec: ServiceRecord) -> AirPlayTarget:
    """Convert an mDNS ServiceRecord for `_airplay._tcp` into an AirPlayTarget."""
    return AirPlayTarget(
        name=rec.instance,
        host=rec.host_name,
        port=rec.port,
        ipv6=rec.ipv6,
        ipv4=rec.ipv4,
        ifname=rec.ifname,
        model=rec.txt.get("model", ""),
        device_id=rec.txt.get("deviceid", ""),
        features=rec.txt.get("features", ""),
        srcvers=rec.txt.get("srcvers", ""),
        txt=dict(rec.txt),
    )


def _parse_avahi_txt(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for token in re.findall(r'"([^"]*)"', raw):
        if "=" in token:
            k, v = token.split("=", 1)
            out[k.lower()] = v
        elif token:
            out[token.lower()] = ""
    return out


def _unescape_avahi(text: str) -> str:
    """avahi-browse writes bytes that are special to it as \\DDD (decimal) or behind a backslash."""
    raw = re.sub(rb"\\(\d{3}|.)",
                 lambda m: bytes([int(m[1]) & 0xFF]) if len(m[1]) == 3 else m[1],
                 text.encode("utf-8", "surrogateescape"))
    return raw.decode("utf-8", "replace")


def discover_lan_airplay(timeout: float = 3.0) -> list[AirPlayTarget]:
    """Discover LAN `_airplay._tcp` receivers via avahi-browse(1), if installed."""
    avahi = shutil.which("avahi-browse")
    if not avahi:
        return []
    try:
        output = subprocess.run(
            [avahi, "-rtpk", "_airplay._tcp"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=max(1.0, timeout),
            check=False,
        ).stdout
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or b""  # one receiver that does not answer must not hide the others
    except (OSError, subprocess.SubprocessError):
        return []
    targets: dict[tuple[str, int], AirPlayTarget] = {}
    for line in output.decode("utf-8", "replace").splitlines():
        if not line.startswith("="):
            continue
        parts = line.split(";")
        if len(parts) < 10:
            continue
        ifname = parts[1]
        proto = parts[2]
        name = _unescape_avahi(parts[3])
        host = parts[6]
        addr = parts[7]
        try:
            port = int(parts[8])
        except ValueError:
            continue
        txt = _parse_avahi_txt(parts[9])
        key = (txt.get("deviceid") or name.lower(), port)
        existing = targets.get(key)
        if existing is None:
            existing = AirPlayTarget(
                name=name,
                host=host,
                port=port,
                ifname=ifname,
                model=txt.get("model", ""),
                device_id=txt.get("deviceid", ""),
                features=txt.get("features", ""),
                srcvers=txt.get("srcvers", ""),
                txt=txt,
            )
            targets[key] = existing
        if proto == "IPv4" and not existing.ipv4:
            existing.ipv4 = addr
        elif proto == "IPv6" and not existing.ipv6:
            existing.ipv6 = addr
            existing.ifname = ifname  # a link-local address only works there
    return list(targets.values())


def discover_airplay_targets(
    ifname: str = "awdl0",
    timeout: float = 5.0,
    include_lan: bool = True,
) -> list[AirPlayTarget]:
    """Discover AirPlay targets on AWDL (link-local mDNS) and optionally LAN."""
    found: dict[tuple[str, int], AirPlayTarget] = {}
    lan: list[AirPlayTarget] = []
    lan_search = threading.Thread(
        target=lambda: lan.extend(discover_lan_airplay(timeout=min(3.0, timeout))), daemon=True)
    if include_lan:
        lan_search.start()
    mdns: Optional[LinkLocalMdns] = None
    info = get_interface_info(ifname)
    if info is not None:
        info = ensure_interface_up(ifname) or info
        try:
            mdns = LinkLocalMdns(
                ifname=info.name,
                on_source=lambda ip: ensure_peer_neighbor(info.name, ip, register=False),
                browse_services=(AIRPLAY_SERVICE, RAOP_SERVICE),
            )
            mdns.start()
        except OSError as exc:
            LOG.debug("AirPlay AWDL mDNS unavailable on %s: %s", ifname, exc)
            mdns = None

    try:
        if mdns is not None:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                mdns.send_query(AIRPLAY_SERVICE)
                mdns.send_query(RAOP_SERVICE)
                time.sleep(0.8)
            for rec in mdns.services(AIRPLAY_SERVICE):
                t = target_from_record(rec)
                if t.ipv6:
                    ensure_peer_neighbor(info.name, t.ipv6)
                found[(t.device_id or t.name.lower(), t.port)] = t
    finally:
        if mdns is not None:
            mdns.stop()

    if include_lan:
        lan_search.join()
        for t in lan:
            key = (t.device_id or t.name.lower(), t.port)
            if key not in found:
                found[key] = t
    return list(found.values())


class _AirPlayHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 connection supporting scoped IPv6 link-local addresses (e.g. awdl0)."""

    def __init__(self, host: str, port: int, ifindex: int = 0, timeout: float = 10.0) -> None:
        super().__init__(host, port, timeout=timeout)
        self._ifindex = ifindex

    def connect(self) -> None:
        if ":" in self.host:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((self.host, self.port, 0, self._ifindex))
        else:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock = sock


class AirPlayClient:
    """Clean-room HTTP/1.1 AirPlay client for `/server-info`, `/photo`, `/play`, and control."""

    def __init__(
        self,
        host: str,
        port: int = AIRPLAY_DEFAULT_PORT,
        ifname: str = "",
        timeout: float = 10.0,
    ) -> None:
        self.host = host.split("%", 1)[0]
        self.port = port
        self.ifname = ifname
        self.ifindex = socket.if_nametoindex(ifname) if (ifname and ":" in self.host) else 0
        self.timeout = timeout
        self.session_id = secrets.token_hex(16)
        self._conn: Optional[_AirPlayHTTPConnection] = None

    def _connect(self) -> _AirPlayHTTPConnection:
        if self._conn is None:
            self._conn = _AirPlayHTTPConnection(self.host, self.port, self.ifindex, self.timeout)
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
            self._conn = None

    def _request(
        self,
        method: str,
        path: str,
        body: bytes = b"",
        headers: Optional[dict[str, str]] = None,
    ) -> tuple[int, dict[str, str], bytes]:
        hdrs = {
            "User-Agent": "MediaControl/1.0",
            "X-Apple-Session-ID": self.session_id,
        }
        if headers:
            hdrs.update(headers)
        if body or method in ("POST", "PUT"):
            hdrs.setdefault("Content-Length", str(len(body)))
        conn = self._connect()
        try:
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
        except Exception:
            self.close()
            raise

    def server_info(self) -> dict:
        """Query `GET /server-info` (returns parsed plist dict or raw info)."""
        status, _hdrs, data = self._request("GET", "/server-info")
        if status >= 400:
            raise RuntimeError(f"/server-info returned HTTP {status}")
        if data:
            try:
                parsed = plistlib.loads(data)
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                pass
        return {"status": status, "raw_length": len(data)}

    def show_photo(self, photo_bytes: bytes, transition: str = "None") -> int:
        """Display a JPEG/PNG image via `PUT /photo`."""
        status, _hdrs, _data = self._request(
            "PUT",
            "/photo",
            body=photo_bytes,
            headers={"X-Apple-Transition": transition},
        )
        if status >= 400:
            raise RuntimeError(f"/photo rejected with HTTP {status}")
        return status

    def play_url(self, url: str, start_position: float = 0.0) -> int:
        """Start video playback of `url` via `POST /play`."""
        body = (
            f"Content-Location: {url}\n"
            f"Start-Position: {start_position:.6f}\n"
        ).encode("utf-8")
        status, _hdrs, _data = self._request(
            "POST",
            "/play",
            body=body,
            headers={"Content-Type": "text/parameters"},
        )
        if status >= 400:
            raise RuntimeError(f"/play rejected with HTTP {status}")
        return status

    def scrub(self, position_sec: float) -> int:
        status, _hdrs, _data = self._request("POST", f"/scrub?position={position_sec:.3f}")
        return status

    def set_rate(self, rate: float) -> int:
        status, _hdrs, _data = self._request("POST", f"/rate?value={rate:.6f}")
        return status

    def stop(self) -> int:
        status, _hdrs, _data = self._request("POST", "/stop")
        return status

    def playback_info(self) -> dict:
        status, _hdrs, data = self._request("GET", "/playback-info")
        if status >= 400:
            return {"status": status}
        if data:
            try:
                parsed = plistlib.loads(data)
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                pass
        return {"status": status}


def _local_ip_for_target(target_host: str, target_port: int, ifname: str = "") -> str:
    """Find the local source IP that reaches target_host."""
    if ":" in target_host:
        ifindex = socket.if_nametoindex(ifname) if ifname else 0
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            s.connect((target_host, target_port, 0, ifindex))
            return s.getsockname()[0]
        finally:
            s.close()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target_host, target_port))
        return s.getsockname()[0]
    finally:
        s.close()


class LocalMediaServer:
    """Ephemeral HTTP/1.1 Range-capable server for casting local files to an AirPlay receiver."""

    def __init__(self, file_path: Path, bind_host: str, ifindex: int = 0) -> None:
        self.file_path = Path(file_path).resolve()
        self.bind_host = bind_host
        self.ifindex = ifindex
        self.token = secrets.token_urlsafe(12)
        self.mime = mimetypes.guess_type(self.file_path.name)[0] or "application/octet-stream"
        self._httpd: Optional[LocalHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.port = 0
        self._busy = 0
        self._last_use = time.monotonic()
        self._use_lock = threading.Lock()

    def _use(self, count: int) -> None:
        with self._use_lock:
            self._busy += count
            self._last_use = time.monotonic()

    def idle_for(self) -> float:
        """Seconds since the receiver last read from us."""
        with self._use_lock:
            return 0.0 if self._busy else time.monotonic() - self._last_use

    @property
    def url(self) -> str:
        encoded = urllib.parse.quote(self.file_path.name)
        host = f"[{self.bind_host}]" if ":" in self.bind_host else self.bind_host
        return f"http://{host}:{self.port}/{self.token}/{encoded}"

    def start(self) -> None:
        media_path = self.file_path
        expected_prefix = f"/{self.token}/"
        mime_type = self.mime
        use = self._use

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = CLIENT_TIMEOUT

            def log_message(self, fmt: str, *args) -> None:
                LOG.debug("MediaHTTP %s: " + fmt, self.address_string(), *args)

            def _serve(self, head_only: bool) -> None:
                if not self.path.startswith(expected_prefix):
                    self.send_error(404)
                    return
                use(1)
                try:
                    self._send_file(head_only)
                except OSError as exc:
                    LOG.debug("Media request ended: %s", exc)
                    self.close_connection = True
                finally:
                    use(-1)

            def _send_file(self, head_only: bool) -> None:
                size = media_path.stat().st_size
                start, end = 0, size - 1
                status = 200
                rng = self.headers.get("Range")
                if rng and rng.startswith("bytes="):
                    spec = rng[6:].split(",", 1)[0].strip()
                    a, _, b = spec.partition("-")
                    try:
                        if a:
                            start = int(a)
                            end = int(b) if b else size - 1
                        elif b:
                            start = max(0, size - int(b))
                        end = min(end, size - 1)
                        status = 206
                    except ValueError:
                        start, end = 0, size - 1
                    if status == 206 and not 0 <= start <= end:
                        self.send_response(416)
                        self.send_header("Content-Range", f"bytes */{size}")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                length = (end - start + 1) if size > 0 else 0
                self.send_response(status)
                self.send_header("Content-Type", mime_type)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(length))
                if status == 206:
                    self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
                self.end_headers()
                if head_only or length == 0:
                    return
                with media_path.open("rb") as fh:
                    fh.seek(start)
                    rem = length
                    while rem > 0:
                        chunk = fh.read(min(262144, rem))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        rem -= len(chunk)
                    if rem > 0:  # the file got shorter
                        self.close_connection = True

            def do_GET(self) -> None:  # noqa: N802
                self._serve(False)

            def do_HEAD(self) -> None:  # noqa: N802
                self._serve(True)

        if ":" in self.bind_host:
            class _V6Server(LocalHTTPServer):
                address_family = socket.AF_INET6
                daemon_threads = True
                allow_reuse_address = True

            self._httpd = _V6Server((self.bind_host, 0, 0, self.ifindex), _Handler)
        else:
            class _V4Server(LocalHTTPServer):
                daemon_threads = True
                allow_reuse_address = True

            self._httpd = _V4Server((self.bind_host, 0), _Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, kwargs={"poll_interval": 0.2},
            name="airplay-media", daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


class AirPlayReceiver:
    """Clean-room peer-to-peer AirPlay photo & URL receiver advertised over AWDL."""

    def __init__(
        self,
        ifname: str = "awdl0",
        name: Optional[str] = None,
        port: int = AIRPLAY_DEFAULT_PORT,
        save_dir: Optional[Path] = None,
        hci: int = 0,
        ble: bool = True,
        on_photo: Optional[Callable[[Path], None]] = None,
        on_play_url: Optional[Callable[[str, float], None]] = None,
    ) -> None:
        self.ifname = ifname
        self.name = name or socket.gethostname()
        self.port = port
        self.save_dir = Path(save_dir or (Path.home() / "Downloads" / "AirPlay")).expanduser()
        self.hci = hci
        self.use_ble = ble
        self.on_photo = on_photo
        self.on_play_url = on_play_url
        self._httpd: Optional[LocalHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._mdns: Optional[LinkLocalMdns] = None
        self._ble: Optional[BlueZAdvertiser] = None
        self.actual_port = port
        self.device_id = ""

    def start(self) -> None:
        info = ensure_interface_up(self.ifname)
        if info is None:
            raise RuntimeError(f"{self.ifname} is not available")
        self.save_dir.mkdir(parents=True, exist_ok=True)
        self.device_id = info.mac.upper()
        device_id = self.device_id
        save_dir = self.save_dir
        on_photo = self.on_photo
        on_play_url = self.on_play_url
        state = {"playing": False, "url": "", "rate": 0.0, "position": 0.0}

        class _ReceiverHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = CLIENT_TIMEOUT

            def log_message(self, fmt: str, *args) -> None:
                LOG.debug("AirPlayRecv %s: " + fmt, self.address_string(), *args)

            def _body_size(self, limit: int) -> int:
                """Length of the body, or -1 after refusing it: anybody near can connect."""
                try:
                    size = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    size = -1
                if 0 <= size <= limit:
                    return size
                self.close_connection = True
                self.send_error(413 if size > limit else 400)
                return -1

            def _save_photo(self, size: int) -> Optional[Path]:
                head = self.rfile.read(min(size, 16))
                ext = ".png" if head.startswith(b"\x89PNG") else ".jpg"
                out = save_dir / f"airplay-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4)}{ext}"
                part = out.with_name(f".{out.name}.part")
                try:
                    with part.open("xb") as fh:
                        fh.write(head)
                        left = size - len(head)
                        while left > 0:
                            chunk = self.rfile.read(min(262144, left))
                            if not chunk:
                                return None
                            fh.write(chunk)
                            left -= len(chunk)
                    part.rename(out)
                    return out
                finally:
                    part.unlink(missing_ok=True)

            def _send_plist(self, obj: dict) -> None:
                raw = plistlib.dumps(obj, fmt=plistlib.FMT_XML)
                self.send_response(200)
                self.send_header("Content-Type", "text/x-apple-plist+xml")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/server-info"):
                    self._send_plist({
                        "deviceid": device_id,
                        "features": 0x5A7FFFF7,
                        "model": "AuroraLinux1,1",
                        "protovers": "1.0",
                        "srcvers": "220.68",
                    })
                elif self.path.startswith("/playback-info"):
                    self._send_plist({
                        "duration": 0.0,
                        "position": state["position"],
                        "rate": state["rate"],
                        "readyToPlay": state["playing"],
                    })
                else:
                    self.send_error(404)

            def do_PUT(self) -> None:  # noqa: N802
                if self.path.startswith("/photo"):
                    size = self._body_size(MAX_PHOTO)
                    if size < 0:
                        return
                    if shutil.disk_usage(save_dir).free - size < DISK_RESERVE:
                        self.close_connection = True
                        self.send_error(507)
                        return
                    out = self._save_photo(size)
                    if out is None:
                        self.close_connection = True
                        return
                    LOG.info("AirPlay photo received (%d bytes) -> %s", size, out)
                    if on_photo is not None:
                        on_photo(out)
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_error(404)

            def do_POST(self) -> None:  # noqa: N802
                size = self._body_size(MAX_COMMAND)
                if size < 0:
                    return
                body = self.rfile.read(size)
                if self.path.startswith("/play"):
                    url, pos = "", 0.0
                    if body.startswith(b"bplist") or body.lstrip().startswith(b"<?xml"):
                        try:
                            pl = plistlib.loads(body)
                            url = str(pl.get("Content-Location", ""))
                            pos = float(pl.get("Start-Position", 0.0) or 0.0)
                        except Exception:
                            pass
                    else:
                        for line in body.decode("utf-8", errors="replace").splitlines():
                            if line.lower().startswith("content-location:"):
                                url = line.split(":", 1)[1].strip()
                            elif line.lower().startswith("start-position:"):
                                try:
                                    pos = float(line.split(":", 1)[1].strip())
                                except ValueError:
                                    pass
                    state.update({"playing": bool(url), "url": url, "rate": 1.0, "position": pos})
                    LOG.info("AirPlay /play url=%s start=%.2f", url, pos)
                    if url and on_play_url is not None:
                        on_play_url(url, pos)
                elif self.path.startswith("/stop"):
                    state.update({"playing": False, "rate": 0.0})
                elif self.path.startswith("/rate"):
                    qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                    try:
                        state["rate"] = float(qs.get("value", ["1"])[0])
                    except ValueError:
                        pass
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        class _V6Server(LocalHTTPServer):
            address_family = socket.AF_INET6
            daemon_threads = True
            allow_reuse_address = True

        self._httpd = _V6Server((info.ipv6_link_local, self.port, 0, info.ifindex), _ReceiverHandler)
        self.actual_port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, kwargs={"poll_interval": 0.2},
            name="airplay-recv", daemon=True,
        )
        self._thread.start()

        host_label = dns_label(self.name)
        self._mdns = LinkLocalMdns(
            ifname=info.name,
            host_label=host_label,
            ipv6=info.ipv6_link_local,
            on_source=lambda ip: ensure_peer_neighbor(info.name, ip, register=False),
        )
        self._mdns.register_service(
            AIRPLAY_SERVICE,
            self.name,
            self.actual_port,
            txt={
                "deviceid": self.device_id,
                "features": "0x5A7FFFF7,0x1E",
                "flags": "0x4",
                "model": "AuroraLinux1,1",
                "srcvers": "220.68",
                "vv": "2",
            },
        )
        self._mdns.start()

        if self.use_ble:
            self._ble = BlueZAdvertiser(adapter_index=self.hci, instance_id=2)
            beacon = AirPlayTargetBeacon(flags=0x00, config_seed=0x01, ipv4="0.0.0.0")
            if not self._ble.start_ad_bytes(beacon.to_ad_bytes()):
                self._ble = None
        LOG.info("AirPlay receiver active on [%s%%%s]:%d (%s)",
                 info.ipv6_link_local, info.name, self.actual_port, self.name)

    def stop(self) -> None:
        if self._ble is not None:
            self._ble.stop()
            self._ble = None
        if self._mdns is not None:
            self._mdns.stop()
            self._mdns = None
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def _wait_until_played(client: AirPlayClient, server: LocalMediaServer) -> None:
    """The receiver reads the file from us while it plays, so stay until it is done with it."""
    started, errors = False, 0
    while True:
        time.sleep(2.0)
        try:
            info = client.playback_info()
            duration = float(info.get("duration") or 0.0)
            position = float(info.get("position") or 0.0)
            errors = 0
        except (OSError, http.client.HTTPException, TypeError, ValueError):
            duration = position = 0.0
            errors += 1
        if duration > 0:
            started = True
        if started and not errors and (duration <= 0 or position >= duration - 0.5):
            return
        if (errors or not started) and server.idle_for() > 60.0:
            return


def cast_media_to_target(
    target: AirPlayTarget,
    media: str,
    wait_seconds: float = 0.0,
) -> int:
    """Cast a local photo, local video file, or HTTP(S) URL to an AirPlayTarget.

    For a local video, 0 for `wait_seconds` waits until it was played."""
    client = AirPlayClient(target.address, target.port, ifname=target.ifname)
    server: Optional[LocalMediaServer] = None
    try:
        if media.startswith(("http://", "https://")):
            return client.play_url(media)
        path = Path(media).expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError(str(path))
        if path.suffix.lower() in PHOTO_EXTENSIONS:
            status = client.show_photo(path.read_bytes())
            if wait_seconds > 0:
                time.sleep(wait_seconds)
            return status
        local_ip = _local_ip_for_target(target.address, target.port, target.ifname)
        ifindex = socket.if_nametoindex(target.ifname) if (":" in local_ip and target.ifname) else 0
        server = LocalMediaServer(path, local_ip, ifindex=ifindex)
        server.start()
        LOG.info("Serving %s at %s for AirPlay target %s", path.name, server.url, target.name)
        status = client.play_url(server.url)
        if wait_seconds > 0:
            time.sleep(wait_seconds)
        else:
            _wait_until_played(client, server)
        return status
    finally:
        if server is not None:
            server.stop()
        client.close()
