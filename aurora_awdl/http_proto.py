# SPDX-License-Identifier: GPL-2.0-only
"""AWDL HTTPS server and client over IPv6 link-local with binary plist payloads.

Implements the three HTTP POST endpoints:
  - POST /Discover : capability exchange
  - POST /Ask      : transfer offer & user approval
  - POST /Upload   : gzip-compressed POSIX odc CPIO stream upload
"""

from __future__ import annotations

from dataclasses import dataclass, field
import errno
import http.client
import io
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import logging
from pathlib import Path
import plistlib
import re
import secrets
import select
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
from typing import Callable, Iterable, Optional, Sequence

from .names import dns_label
from .archive import (
    DEFAULT_MAX_EXTRACT_BYTES,
    check_sendable,
    iter_share_archive_frames,
    pack_share_archive,
    share_names,
    uti_for_path,
)
from .sockopts import tune_tcp
from .upload import UPLOAD_IDLE_TIMEOUT, IncomingUpload, UploadCancelled, UploadGrants

LOG = logging.getLogger(__name__)

MEDIA_CAPABILITIES_JSON = (
    b'{"Version":1,"Codecs":{"hvc1":{"Profiles":{"Main":{"MaxLevel":153}}}},'
    b'"ContainerFormats":{"public.heic":{},"public.jpeg":{},"public.png":{}}}'
)


@dataclass
class IncomingOffer:
    """Metadata presented by a remote sender during POST /Ask."""

    sender_name: str
    sender_model: str
    files: list[dict]
    remote_addr: str
    items: list[dict] = field(default_factory=list)
    # The preview the sender attached (FileIcon: a JPEG or JPEG 2000 thumbnail), or b""
    icon: bytes = b""
    transfer_id: str = ""
    total_bytes: int = 0
    sender_id: str = ""
    # True once the sender has hung up: nobody waits for the answer any more
    gone: Callable[[], bool] = field(default=lambda: False, compare=False, repr=False)
    # Set by an ask_callback that opened the door for the upload itself (UploadGrants.grant)
    granted: bool = False


def generate_self_signed_cert(cert_dir: Path, common_name: str = "aurora-awdl") -> tuple[Path, Path]:
    """Generate a local self-signed ECDSA TLS certificate using openssl(1)."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path = cert_dir / "cert.pem"
    key_path = cert_dir / "key.pem"
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path
    # The subject is "/CN=<label>": a raw name with "/", "=" or "+" would break openssl's parsing
    san_label = dns_label(common_name)
    base_cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
        "-days",
        "365",
        "-nodes",
        "-subj",
        f"/CN={san_label}",
    ]
    ext_args = [
        "-addext",
        f"subjectAltName=DNS:{san_label}.local",
        "-addext",
        "basicConstraints=CA:FALSE",
        "-addext",
        "keyUsage=digitalSignature,keyEncipherment",
        "-addext",
        "extendedKeyUsage=serverAuth,clientAuth",
    ]
    proc = subprocess.run(
        base_cmd + ext_args,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        subprocess.run(
            base_cmd,
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
    key_path.chmod(0o600)
    return cert_path, key_path


class LocalHTTPServer(ThreadingHTTPServer):
    """An HTTP server that starts at once. HTTPServer looks up the name of the address it binds, to
    fill in server_name: for a link-local one, without a DNS server in reach (no internet, which is
    when AWDL is of most use), that blocked every start for 7.5 seconds."""

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class _IPv6ThreadingHTTPServer(LocalHTTPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 32
    # Every connection is a thread; one peer must not be able to use them all up
    max_connections = 64
    max_per_peer = 12

    def handle_error(self, request, client_address) -> None:
        """A sender that drops its connection (it does after a failed upload) is not a server error."""
        import sys

        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionError, ssl.SSLError, TimeoutError)):
            LOG.debug("connection from %s ended: %s", client_address[0], exc)
            return
        super().handle_error(request, client_address)

    def __init__(
        self,
        server_address: tuple,
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        computer_name: str,
        model_name: str,
        receive_dir: Path,
        ask_callback: Callable[[IncomingOffer], bool],
        on_received: Optional[Callable[[list[Path]], None]] = None,
        on_peer_addr: Optional[Callable[[str], None]] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        keep_failed_dir: Optional[Path] = None,
        on_upload_progress: Optional[Callable[[str, str, int, int], None]] = None,
        on_upload_start: Optional[Callable[[str, str, int, Callable[[], None], str], None]] = None,
        on_upload_end: Optional[Callable[[str, str, bool, str], None]] = None,
        on_received_upload: Optional[Callable[[str, list[Path], str], None]] = None,
        uploads: Optional[UploadGrants] = None,
    ) -> None:
        self.keep_failed_dir = keep_failed_dir
        self.computer_name = computer_name
        self.model_name = model_name
        self.receive_dir = receive_dir
        self.ask_callback = ask_callback
        self.on_received = on_received
        self.on_peer_addr = on_peer_addr
        self.on_upload_progress = on_upload_progress
        self.on_upload_start = on_upload_start
        self.on_upload_end = on_upload_end
        self.on_received_upload = on_received_upload
        self.on_received_from: Optional[Callable[[list[Path], str], None]] = None
        self.uploads = uploads if uploads is not None else UploadGrants()
        self._conn_lock = threading.Lock()
        self._conns: dict[str, int] = {}
        self._open: set[socket.socket] = set()
        self._closing = False
        super().__init__(server_address, handler_cls, bind_and_activate=False)
        if hasattr(socket, "IPV6_FREEBIND"):
            try:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_FREEBIND, 1)
            except OSError:
                pass
        elif hasattr(socket, "IP_FREEBIND"):
            try:
                self.socket.setsockopt(socket.SOL_IP, socket.IP_FREEBIND, 1)
            except OSError:
                pass
        tune_tcp(self.socket)  # accepted connections inherit it
        try:
            self.server_bind()
            self.server_activate()
        except BaseException:
            self.server_close()
            raise
        self.ssl_context = ssl_context

    def process_request(self, request, client_address) -> None:
        key = client_address[0]
        with self._conn_lock:
            mine, everyone = self._conns.get(key, 0), sum(self._conns.values())
            full = mine >= self.max_per_peer or everyone >= self.max_connections
            if not full:
                self._conns[key] = mine + 1
        if full:
            LOG.warning("Refused a connection from %s: %d open from it, %d in all", key, mine, everyone)
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connection_done(key)
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connection_done(client_address[0])

    def _connection_done(self, key: str) -> None:
        with self._conn_lock:
            left = self._conns.get(key, 0) - 1
            if left > 0:
                self._conns[key] = left
            else:
                self._conns.pop(key, None)

    def finish_request(self, request, client_address) -> None:
        """TLS handshake in the connection's own thread.

        With the listening socket wrapped, every handshake ran inside accept() on the one
        serving thread, so a peer that stalled in its handshake held back every later connection.
        """
        if self.ssl_context is None:
            super().finish_request(request, client_address)
            return
        request.settimeout(TLS_HANDSHAKE_TIMEOUT)
        try:
            tls = self.ssl_context.wrap_socket(request, server_side=True, do_handshake_on_connect=False)
        except (OSError, ssl.SSLError) as exc:  # gone already
            LOG.debug("connection from %s: %s", client_address[0], exc)
            return
        with self._conn_lock:
            self._open.add(tls)
            closing = self._closing
        try:
            if closing:
                return
            try:
                tls.do_handshake()
            except (OSError, ssl.SSLError) as exc:
                LOG.debug("TLS handshake with %s failed: %s", client_address[0], exc)
                return
            tls.settimeout(SOCKET_TIMEOUT)
            self.RequestHandlerClass(tls, client_address, self)
        finally:
            with self._conn_lock:
                self._open.discard(tls)
            try:
                tls.close()
            except OSError:
                pass

    def hang_up(self) -> None:
        """End every open connection. A phone keeps one for minutes, and would go on talking to a
        receiver that is off."""
        with self._conn_lock:
            self._closing = True
            for sock in self._open:
                _shut_socket(sock)


TLS_HANDSHAKE_TIMEOUT = 20.0
# One read or write on an open connection
SOCKET_TIMEOUT = 30.0
# How long a connection may sit there between requests. After /Ask a phone may first fetch the
# originals from its cloud; after an upload nothing more is expected, though iPhones hold on to it.
REQUEST_IDLE_TIMEOUT = 900.0
AFTER_UPLOAD_IDLE_TIMEOUT = 30.0
# After answering an upload early, how long the end of its body may still take to arrive.
UPLOAD_TAIL_WAIT = 5.0
MAX_BODY = DEFAULT_MAX_EXTRACT_BYTES
# For the plists of /Discover and /Ask, which are kept in memory. The largest hold a preview picture
# and the names of thousands of files: a few MB.
MAX_META_BODY = 16 * 1024 * 1024
MAX_CHUNK_LINE = 8192


def _shut_socket(sock: Optional[socket.socket]) -> None:
    """Wake whatever thread is blocked on this connection; it sees the end of the stream.

    Not SSLSocket.shutdown(): that drops the TLS object another thread may be reading from. Not
    close() either: the number could be reused while that thread still holds it.
    """
    if sock is not None:
        try:
            socket.socket.shutdown(sock, socket.SHUT_RDWR)
        except OSError:
            pass


def _peer_hung_up(sock: socket.socket) -> bool:
    poll = select.poll()
    try:
        poll.register(sock, select.POLLRDHUP)
        return bool(poll.poll(0))
    except (OSError, ValueError):
        return True


class _BodyReader:
    """Reads a request body straight from the (TLS) socket, without blocking past a stall.

    The handler's rfile is unbuffered (rbufsize 0), so nothing of the body sits in a Python
    buffer that poll() cannot see: the socket and the TLS layer's pending bytes are all of it.
    """

    def __init__(self, conn: socket.socket) -> None:
        self.conn = conn
        self.buf = bytearray()  # read from the socket, not consumed yet (the next request too)
        self.eof = False
        self._poll = select.poll()  # select() cannot take a descriptor above 1023
        self._poll.register(conn, select.POLLIN)
        self.expect(0, 0)

    def expect(self, length: Optional[int], limit: int) -> None:
        """A new request: its body is length bytes long, or chunked (None), and at most limit."""
        self.size = 0
        self._limit = limit
        self._chunked = length is None
        self._left = length or 0
        # size | data | crlf | trailer | done
        self._state = "size" if self._chunked else "data" if self._left else "done"

    @property
    def done(self) -> bool:
        return self._state == "done"

    def fill(self, timeout: Optional[float]) -> str:
        """One read: "data", "idle" (nothing within timeout) or "eof"."""
        if self.eof:
            return "eof"
        pending = getattr(self.conn, "pending", None)
        if not (pending is not None and pending() > 0):
            if not self._poll.poll(None if timeout is None else max(0, int(timeout * 1000))):
                return "idle"
        try:
            data = self.conn.recv(65536)
        except ssl.SSLWantReadError:
            return "data"
        except TimeoutError:  # part of a TLS record came, and no more
            return "idle"
        except (ConnectionError, ssl.SSLError):
            data = b""
        if not data:
            self.eof = True
            return "eof"
        self.buf += data
        return "data"

    def _framing(self) -> bool:
        """Consume one line around the chunks; False if it has not all come yet."""
        nl = self.buf.find(b"\n", 0, MAX_CHUNK_LINE)
        if nl < 0:
            if len(self.buf) >= MAX_CHUNK_LINE:
                raise ValueError("endless line in a chunked body")
            return False
        line = bytes(self.buf[:nl]).strip()
        del self.buf[:nl + 1]
        if self._state == "crlf":
            if line:
                raise ValueError(f"no CRLF after a chunk: {line[:16]!r}")
            self._state = "size"
        elif self._state == "trailer":
            if not line:
                self._state = "done"
        else:
            digits = line.split(b";", 1)[0].strip()
            if not digits:
                return True
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", digits):
                raise ValueError(f"bad chunk size: {digits[:16]!r}")
            self._left = int(digits, 16)
            if self.size + self._left > self._limit:
                raise ValueError("chunked body too large")
            self._state = "data" if self._left else "trailer"
        return True

    def next(self, timeout: Optional[float]) -> tuple[str, bytes]:
        """The next piece of the body: ("data", piece), or with b"" "end" (the body is over),
        "eof" (the connection ended first) or "idle" (nothing came within timeout)."""
        while True:
            if self._state == "done":
                return "end", b""
            if self._state == "data":
                if self.buf:
                    if len(self.buf) <= self._left:
                        piece = bytes(self.buf)
                        self.buf.clear()
                    else:
                        piece = bytes(memoryview(self.buf)[:self._left])
                        del self.buf[:self._left]
                    self._left -= len(piece)
                    self.size += len(piece)
                    if self._left == 0:
                        self._state = "crlf" if self._chunked else "done"
                    return "data", piece
            elif self._framing():
                continue
            how = self.fill(timeout)
            if how != "data":
                return how, b""

    def drain(self, timeout: float) -> bool:
        """Read past what is left of the body; True once its end came."""
        deadline = time.monotonic() + timeout
        try:
            while True:
                how, _piece = self.next(max(0.0, deadline - time.monotonic()))
                if how != "data":
                    return how == "end"
                if time.monotonic() > deadline:
                    return False
        except ValueError:
            return False


class _ReaderIO(io.RawIOBase):
    """The handler's rfile: the request line and headers come out of the body reader's buffer
    first, so bytes it read past a body (a pipelined request) are not lost."""

    def __init__(self, reader: _BodyReader) -> None:
        super().__init__()
        self.reader = reader
        self.idle = REQUEST_IDLE_TIMEOUT

    def readable(self) -> bool:
        return True

    def peek(self, _n: int = 0) -> bytes:  # lets readline() take a line at a time
        return bytes(self.reader.buf[:4096])

    def readinto(self, b) -> int:
        r = self.reader
        if not r.buf and r.fill(self.idle) != "data":
            return 0  # gone, or idle for too long: the handler closes the connection
        n = min(len(b), len(r.buf))
        b[:n] = r.buf[:n]
        del r.buf[:n]
        return n


class _ShareRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Unbuffered: the body reader polls the socket itself (see _BodyReader)
    rbufsize = 0

    def setup(self) -> None:
        super().setup()
        self._reader = _BodyReader(self.connection)
        self.rfile = _ReaderIO(self._reader)

    def log_message(self, fmt: str, *args) -> None:
        LOG.debug("HTTPS %s: " + fmt, self.address_string(), *args)

    def _expect_body(self, limit: int) -> None:
        """Set the reader up for this request's body; ValueError if its headers make no sense."""
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            self._reader.expect(None, limit)
            return
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 <= length <= limit:
            raise ValueError(f"unacceptable Content-Length {length}")
        self._reader.expect(length, limit)

    def _read_body(self) -> bytes:
        self._expect_body(MAX_META_BODY)
        out = bytearray()
        while True:
            how, piece = self._reader.next(SOCKET_TIMEOUT)
            if how == "end":
                return bytes(out)
            if how != "data":
                raise ConnectionError(f"the body stopped after {len(out)} bytes ({how})")
            out += piece

    def _answer(self, status: int, payload: Optional[dict] = None, close: bool = False) -> bool:
        """Send the reply. False if the peer is not there to take it: that is never an error of
        the request itself, which may have worked."""
        body = plistlib.dumps(payload, fmt=plistlib.FMT_BINARY) if payload is not None else b""
        try:
            self.send_response(status)
            if payload is not None:
                self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            if close:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            if body:
                self.wfile.write(body)
            return True
        except OSError as exc:
            self.close_connection = True
            LOG.info("%s: %s did not take our answer (%d): %s", self.path, self.client_address[0],
                     status, exc)
            return False

    def do_POST(self) -> None:  # noqa: N802
        server: _IPv6ThreadingHTTPServer = self.server  # type: ignore[assignment]
        t0 = time.monotonic()
        self.rfile.idle = REQUEST_IDLE_TIMEOUT
        if server.on_peer_addr:
            try:
                server.on_peer_addr(self.client_address[0])
            except Exception as exc:
                LOG.debug("on_peer_addr hook error: %s", exc)
            if time.monotonic() - t0 > 0.5:
                LOG.warning("%s from %s: the peer hook took %.1f s before the body was read",
                            self.path, self.client_address[0], time.monotonic() - t0)
        if self.path == "/Upload":
            self._handle_upload(server)
            return
        try:
            body = self._read_body()
        except (OSError, ValueError) as exc:
            LOG.warning("Failed to read request body for %s: %s", self.path, exc)
            self._answer(400, close=True)
            return
        status, payload = share_response(server, self.path, self.headers, body, self.client_address[0],
                                         gone=lambda: _peer_hung_up(self.connection))
        self._answer(status, payload)

    def _handle_upload(self, server: _IPv6ThreadingHTTPServer) -> None:
        """Stream POST /Upload directly to disk in O(1) RAM and answer as soon as TRAILER!!! arrives."""
        remote = self.client_address[0]
        try:
            self._expect_body(MAX_BODY)
        except ValueError as exc:
            LOG.warning("Upload from %s: %s", remote, exc)
            self._answer(400, close=True)
            return
        if self._reader.done:
            LOG.info("Upload: 0 bytes (no body) from %s", remote)
            self._answer(200)
            return
        grant = server.uploads.take(remote)
        if grant is None:
            LOG.warning("Upload from %s refused: it has no accepted request", remote)
            self._answer(401, close=True)
            self._reader.drain(1.0)
            return

        try:
            up = IncomingUpload(server, remote, self.headers, grant=grant,
                                cancel=lambda: _shut_socket(self.connection))
        except OSError as exc:
            LOG.warning("Upload from %s: no place for it: %s", remote, exc)
            server.uploads.put_back(remote, grant)
            self._answer(507, close=True)
            self._reader.drain(1.0)
            return
        try:
            heard = time.monotonic()
            while True:
                how, piece = self._reader.next(1.0)
                if how == "data":
                    heard = time.monotonic()
                    if up.feed(piece):
                        break
                elif up.cancelled:
                    raise UploadCancelled()
                elif how != "idle":
                    up.finish()  # raises unless the archive is whole
                    break
                elif time.monotonic() - heard > UPLOAD_IDLE_TIMEOUT:
                    raise TimeoutError(f"nothing came for {UPLOAD_IDLE_TIMEOUT:.0f} s")
        except Exception as exc:
            up.failed(exc)
            if self._answer(507 if getattr(exc, "errno", None) == errno.ENOSPC else 400, close=True):
                self._reader.drain(1.0)  # closing with unread bytes would reset our answer away
            return

        # Answer as soon as the files are complete: the sender does not wait for them to be moved
        # to Downloads, nor for the end of its own body (some hold it back until they are answered).
        ended = self._reader.drain(0)
        self._answer(200)
        up.deliver("its end" if ended else "the complete archive")
        self.rfile.idle = AFTER_UPLOAD_IDLE_TIMEOUT
        if not ended and not self.close_connection:
            t1 = time.monotonic()
            ended = self._reader.drain(UPLOAD_TAIL_WAIT)
            LOG.info("Upload body %s %.1f s after the answer",
                     "ended" if ended else "still open (closing the connection)", time.monotonic() - t1)
            if not ended:
                self.close_connection = True


def share_response(ctx, path: str, headers, body: bytes, remote_addr: str,
                   gone: Callable[[], bool] = lambda: False) -> tuple[int, Optional[dict]]:
    """The receiver's answer to /Discover and /Ask, whatever carried it (HTTPS or HTTP/3).

    ctx has computer_name, model_name, ask_callback and uploads (the grants an accepted /Ask goes
    into). Returns the status and a plist payload (None: an empty body).
    """
    if path == "/Discover":
        LOG.info("Incoming /Discover from %s", remote_addr)
        return 200, {
            "ReceiverMediaCapabilities": MEDIA_CAPABILITIES_JSON,
            "ReceiverComputerName": ctx.computer_name,
            "ReceiverModelName": ctx.model_name,
        }
    if path == "/Ask":
        try:
            offer = _parse_ask(body, remote_addr, gone)
        except Exception as exc:
            LOG.warning("Unreadable /Ask from %s: %s", remote_addr, exc)
            return 400, None
        accepted = False
        try:
            accepted = bool(ctx.ask_callback(offer))
        except Exception:
            LOG.exception("The ask callback failed")
        if not accepted:
            return 401, None
        if not offer.granted and (offer.files or not offer.items):  # a yes to a link is not a yes to files
            ctx.uploads.grant(remote_addr, offer.files)
        return 200, {"ReceiverModelName": ctx.model_name, "ReceiverComputerName": ctx.computer_name}
    return 404, None


def _parse_ask(body: bytes, remote_addr: str, gone: Callable[[], bool]) -> IncomingOffer:
    """An /Ask as an offer. Everything in it is the sender's word: any field may be missing or of
    the wrong type (ValueError or another error then)."""
    req = plistlib.loads(body) if body else {}
    if not isinstance(req, dict):
        raise ValueError("not a dictionary")
    _log_ask(req)
    files = [f for f in (req.get("Files") or []) if isinstance(f, dict)]
    total = 0
    for f in files:
        size = f.get("FileSize")
        if isinstance(size, int) and size > 0:
            total += size
    return IncomingOffer(
        sender_name=str(req.get("SenderComputerName") or "Unknown"),
        sender_model=str(req.get("SenderModelName") or "Unknown"),
        files=files,
        remote_addr=remote_addr,
        items=list(req.get("Items") or []),
        icon=_ask_icon(req),
        transfer_id=str(req.get("TransferID") or ""),
        total_bytes=total,
        sender_id=str(req.get("SenderID") or ""),
        gone=gone,
    )


def _ask_icon(req: dict) -> bytes:
    """The thumbnail of an /Ask: the request's FileIcon, else the first file's."""
    icon = req.get("FileIcon")
    if isinstance(icon, (bytes, bytearray)) and icon:
        return bytes(icon)
    for f in req.get("Files") or []:
        if isinstance(f, dict) and isinstance(f.get("FileIcon"), (bytes, bytearray)) and f["FileIcon"]:
            return bytes(f["FileIcon"])
    return b""


def _log_ask(req: dict) -> None:
    """The /Ask fields that shape the upload (no icon, no signed record data)."""
    try:
        keys = sorted(str(k) for k in req)
        files = [
            {k: v for k, v in f.items() if k != "FileIcon" and not isinstance(v, (bytes, bytearray))}
            for f in req.get("Files") or [] if isinstance(f, dict)
        ]
        LOG.info("Ask keys %s; files %s; ConvertMediaFormats %r", keys, files, req.get("ConvertMediaFormats"))
    except Exception as exc:  # logging only
        LOG.debug("Ask logging failed: %s", exc)


class ShareServer:
    """HTTPS server accepting incoming AWDL transfers over IPv6."""

    def __init__(
        self,
        bind_ipv6: str,
        port: int,
        ifindex: int,
        receive_dir: Path,
        computer_name: str,
        model_name: str = "MacBookAir",
        ask_callback: Optional[Callable[[IncomingOffer], bool]] = None,
        on_received: Optional[Callable[[list[Path]], None]] = None,
        on_peer_addr: Optional[Callable[[str], None]] = None,
        cert_dir: Optional[Path] = None,
        keep_failed_dir: Optional[Path] = None,
        on_received_from: Optional[Callable[[list[Path], str], None]] = None,
        on_received_upload: Optional[Callable[[str, list[Path], str], None]] = None,
        on_upload_progress: Optional[Callable[[str, str, int, int], None]] = None,
        on_upload_start: Optional[Callable[[str, str, int, Callable[[], None], str], None]] = None,
        on_upload_end: Optional[Callable[[str, str, bool, str], None]] = None,
        uploads: Optional[UploadGrants] = None,
    ) -> None:
        self.keep_failed_dir = keep_failed_dir
        self.on_received_from = on_received_from
        self.on_received_upload = on_received_upload
        self.on_upload_progress = on_upload_progress
        self.on_upload_start = on_upload_start
        self.on_upload_end = on_upload_end
        self.bind_ipv6 = bind_ipv6
        self.port = port
        self.ifindex = ifindex
        self.receive_dir = receive_dir
        self.computer_name = computer_name
        self.model_name = model_name
        self.ask_callback = ask_callback or (lambda _offer: True)
        self.on_received = on_received
        self.on_peer_addr = on_peer_addr
        self.uploads = uploads if uploads is not None else UploadGrants()
        self._tmp_cert_dir: Optional[tempfile.TemporaryDirectory] = None
        if cert_dir is None:
            self._tmp_cert_dir = tempfile.TemporaryDirectory(prefix="aurora-awdl-tls-")
            cert_dir = Path(self._tmp_cert_dir.name)
        self.cert_path, self.key_path = generate_self_signed_cert(cert_dir, computer_name)
        self._httpd: Optional[_IPv6ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def actual_port(self) -> int:
        if not self._httpd:
            return self.port
        return int(self._httpd.server_address[1])

    def start(self) -> None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        addr = (self.bind_ipv6, self.port, 0, self.ifindex)
        self._httpd = _IPv6ThreadingHTTPServer(
            addr,
            _ShareRequestHandler,
            computer_name=self.computer_name,
            model_name=self.model_name,
            receive_dir=self.receive_dir,
            ask_callback=self.ask_callback,
            on_received=self.on_received,
            on_peer_addr=self.on_peer_addr,
            ssl_context=ctx,
            keep_failed_dir=self.keep_failed_dir,
            on_upload_progress=self.on_upload_progress,
            on_upload_start=self.on_upload_start,
            on_upload_end=self.on_upload_end,
            on_received_upload=self.on_received_upload,
            uploads=self.uploads,
        )
        self._httpd.on_received_from = self.on_received_from
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.2},
            name="awdl-https",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.hang_up()
            self._httpd.server_close()
            self._httpd = None
        if self._thread:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._tmp_cert_dir:
            self._tmp_cert_dir.cleanup()
            self._tmp_cert_dir = None


class _ScopedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection supporting IPv6 link-local scope IDs."""

    def __init__(
        self,
        ipv6: str,
        port: int,
        ifindex: int = 0,
        timeout: float = 30.0,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        super().__init__(host=f"[{ipv6}]", port=port, timeout=timeout, context=context)
        self._raw_ipv6 = ipv6
        self._ifindex = ifindex
        self._connecting: Optional[socket.socket] = None
        self.aborted = False

    def abort(self) -> None:
        """From another thread: end whatever this connection is doing."""
        self.aborted = True
        _shut_socket(self._connecting)
        _shut_socket(self.sock)

    def connect(self) -> None:
        # Name the stage that failed: a TCP connect that times out is the link (AWDL), a TLS
        # handshake that does is the peer refusing us.
        t0 = time.monotonic()
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        tune_tcp(sock)
        sock.settimeout(self.timeout)
        self._connecting = sock
        try:
            sock.connect((self._raw_ipv6, self.port, 0, self._ifindex))
            if self.aborted:
                raise ConnectionAbortedError("cancelled")
        except OSError as exc:
            self._connecting = None
            sock.close()
            raise OSError(f"TCP connect to port {self.port} failed after "
                          f"{time.monotonic() - t0:.1f} s: {exc}") from exc
        t1 = time.monotonic()
        LOG.debug("TCP connected to port %d in %.2f s", self.port, t1 - t0)
        tls = sock
        try:
            # wrap_socket() moves the descriptor into the new object: abort() needs that one
            tls = self._context.wrap_socket(sock, server_hostname=self._raw_ipv6,
                                            do_handshake_on_connect=False)
            self._connecting = tls
            tls.do_handshake()
            self.sock = tls
        except OSError as exc:
            tls.close()
            raise OSError(f"TLS handshake failed after {time.monotonic() - t1:.1f} s "
                          f"(TCP was up): {exc}") from exc
        finally:
            self._connecting = None
        LOG.debug("TLS up in %.2f s (%s)", time.monotonic() - t1, self.sock.version())


class ShareClient:
    """Client for /Discover, /Ask, and /Upload against an AWDL receiver."""

    def __init__(
        self,
        ipv6: str,
        port: int,
        ifindex: int = 0,
        sender_name: Optional[str] = None,
        sender_model: str = "MacBookAir",
        sender_id: Optional[str] = None,
        timeout: float = 30.0,
    ) -> None:
        self.ipv6 = ipv6
        self.port = port
        self.ifindex = ifindex
        self.sender_name = sender_name or socket.gethostname()
        self.sender_model = sender_model
        self.sender_id = sender_id or secrets.token_hex(6)
        self.timeout = timeout
        self._conn: Optional[_ScopedHTTPSConnection] = None
        self._aborted = False
        # AWDL peers use ephemeral self-signed certs over link-local AWDL.
        self._ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._ssl_ctx.check_hostname = False
        self._ssl_ctx.verify_mode = ssl.CERT_NONE

    def close(self) -> None:
        """Close any cached persistent TLS connection."""
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
            self._conn = None

    def abort(self) -> None:
        """From another thread: stop what this client is doing, now. The call in progress raises,
        and no further one starts."""
        self._aborted = True
        conn = self._conn
        if conn is not None:
            conn.abort()

    def _get_conn(self) -> _ScopedHTTPSConnection:
        if self._aborted:
            raise ConnectionAbortedError("cancelled")
        if self._conn is None:
            self._conn = _ScopedHTTPSConnection(
                self.ipv6,
                self.port,
                ifindex=self.ifindex,
                timeout=self.timeout,
                context=self._ssl_ctx,
            )
        return self._conn

    def _post(self, path: str, body: bytes, content_type: str,
              timeout: Optional[float] = None) -> tuple[int, bytes]:
        """POST on the persistent connection. Sent again only when a reused keep-alive connection
        turned out to be closed by the peer; never after a timeout (a second /Ask is a second
        prompt on the phone, and the phone holds /Ask open until the user answers)."""
        headers = {
            "Content-Type": content_type,
            "Content-Length": str(len(body)),
            "User-Agent": "AirDrop/1.0",
            "Connection": "keep-alive",
        }
        for attempt in range(2):
            reused = self._conn is not None and self._conn.sock is not None
            conn = self._get_conn()
            if conn.sock is not None:
                conn.sock.settimeout(timeout or self.timeout)
            conn.timeout = timeout or self.timeout
            try:
                conn.request("POST", path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
                LOG.debug("%s: HTTP %d, %d bytes, headers %s", path, resp.status, len(data),
                          dict(resp.getheaders()))
                if resp.will_close:
                    self.close()
                return resp.status, data
            except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError):
                self.close()
                if attempt == 1 or not reused or self._aborted:
                    raise
                LOG.debug("%s: the kept-alive connection was closed by the peer; new connection", path)
            except (http.client.HTTPException, OSError):
                self.close()
                raise
        raise RuntimeError("unreachable")

    def discover(self) -> dict:
        """Send POST /Discover and return decoded receiver plist."""
        payload = plistlib.dumps({}, fmt=plistlib.FMT_BINARY)
        status, data = self._post("/Discover", payload, "application/octet-stream")
        # An iPhone (2026-11-27) shows no prompt for an /Ask sent on the /Discover connection; on a
        # new connection it does. Close it here.
        self.close()
        if status != 200:
            raise RuntimeError(f"/Discover failed with HTTP {status}")
        return plistlib.loads(data) if data else {}

    def ask(self, paths: Sequence[Path]) -> bool:
        """Send POST /Ask with file metadata; return True if receiver accepts."""
        # No FileSize or TransferID: an iPhone drops the connection at an /Ask that has them
        file_entries = [
            {
                "FileName": name,
                "FileType": uti_for_path(Path(p)),
                "FileBomPath": f"./{name}",
                "FileIsDirectory": Path(p).is_dir(),
                "ConvertMediaFormats": False,
            }
            for p, name in zip(paths, share_names(paths))
        ]
        req = {
            "SenderID": self.sender_id,
            "SenderComputerName": self.sender_name,
            "SenderModelName": self.sender_model,
            "BundleID": "com.apple.finder",
            "Files": file_entries,
            "Items": [],
        }
        body = plistlib.dumps(req, fmt=plistlib.FMT_BINARY)
        # the phone answers /Ask only once the user taps Accept or Decline
        status, _data = self._post("/Ask", body, "application/octet-stream", timeout=max(self.timeout, 180.0))
        LOG.info("/Ask: HTTP %d", status)
        return status == 200

    def upload(self, paths: Sequence[Path], fmt: str = "framed",
               progress: Optional[Callable[[int, int], None]] = None) -> None:
        """Pack files as odc CPIO and send via POST /Upload.

        fmt "framed": length-prefixed zlib or stored frames (application/x-dvzip, chunked,
        with TotalBytes), streamed directly from disk in O(1) memory.
        fmt "gzip": one gzip stream (older senders' format).
        progress(done, total) counts bytes of the files, not of the compressed body.
        """
        total = check_sendable(paths)
        t0 = time.monotonic()
        if fmt == "gzip":
            archive = pack_share_archive(paths)
            status, _data = self._post("/Upload", archive, "application/x-cpio",
                                       timeout=max(self.timeout, 120.0))
            sent_bytes = len(archive)
        elif fmt == "framed":
            packed = 0

            def _on_raw(n: int) -> None:
                nonlocal packed
                packed += n
                if progress is not None:
                    progress(min(packed, total), total)

            status, sent_bytes = self._post_chunked_stream(
                "/Upload",
                iter_share_archive_frames(paths, on_raw=_on_raw),
                {
                    "User-Agent": "AirDrop/1.0",
                    "TotalBytes": str(total),
                    "Content-Type": "application/x-dvzip",
                    "Connection": "keep-alive",
                },
                timeout=max(self.timeout, 300.0),
            )
        else:
            raise ValueError(f"unknown upload format {fmt!r}")
        took = max(time.monotonic() - t0, 1e-3)
        LOG.info("/Upload (%s, %d bytes of files as %d): HTTP %d after %.1f s (%.1f MB/s)", fmt, total,
                 sent_bytes, status, took, total / took / 1e6)
        if status == 507:
            raise RuntimeError("The other device has not enough free space")
        if status != 200:
            raise RuntimeError(f"/Upload failed with HTTP {status}")

    def _post_chunked_stream(self, path: str, chunks: Iterable[bytes], headers: dict,
                             timeout: float) -> tuple[int, int]:
        """Stream an iterable of chunks with Transfer-Encoding: chunked (64 KiB slices).

        Returns the status and the bytes sent. timeout bounds each stall, not the whole transfer."""
        conn = self._get_conn()
        conn.timeout = timeout
        if conn.sock is not None:
            conn.sock.settimeout(timeout)
        sent = 0

        def _parts():
            nonlocal sent
            for frame in chunks:
                for off in range(0, len(frame), 0x10000):
                    part = frame[off : off + 0x10000]
                    yield part
                    sent += len(part)

        try:
            conn.request("POST", path, body=_parts(), headers=headers, encode_chunked=True)
            resp = conn.getresponse()
            data = resp.read()
            LOG.debug("%s: HTTP %d, %d bytes, headers %s", path, resp.status, len(data),
                      dict(resp.getheaders()))
            if resp.will_close:
                self.close()
            return resp.status, sent
        except (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected) as exc:
            status = None if self._aborted else self._early_status(conn)
            self.close()
            if status is not None:
                return status, sent
            raise ConnectionResetError(
                f"the other device closed the connection after {sent / 1e6:.1f} MB") from exc
        except (http.client.HTTPException, OSError):
            self.close()
            raise

    @staticmethod
    def _early_status(conn: _ScopedHTTPSConnection) -> Optional[int]:
        """The answer of a receiver that refused in the middle of the upload (disk full, bad
        archive) and hung up; it may still be readable."""
        try:
            conn.sock.settimeout(2.0)
            head = conn.sock.recv(4096)
        except (OSError, AttributeError):
            return None
        m = re.match(rb"HTTP/1\.[01] (\d{3})", head)
        return int(m.group(1)) if m else None

    def send_files(self, paths: Sequence[Path], fmt: str = "framed",
                   on_asking: Optional[Callable[[dict], None]] = None,
                   progress: Optional[Callable[[int, int], None]] = None) -> dict:
        """Execute full Discover -> Ask -> Upload flow.

        on_asking(discover_reply) is called before the /Ask (the receiver now shows its prompt)."""
        check_sendable(paths)  # before anyone gets a prompt for files that cannot go
        try:
            info = self.discover()
            LOG.info("/Discover: %s", {k: v for k, v in info.items() if not isinstance(v, (bytes, bytearray))})
            if on_asking is not None:
                on_asking(info)
            if not self.ask(paths):
                raise PermissionError("Remote peer declined the transfer")
            self.upload(paths, fmt, progress=progress)
            return info
        finally:
            self.close()
