# SPDX-License-Identifier: GPL-2.0-only
"""AWDL HTTPS server and client over IPv6 link-local with binary plist payloads.

Implements the three HTTP POST endpoints:
  - POST /Discover : capability exchange
  - POST /Ask      : transfer offer & user approval
  - POST /Upload   : gzip-compressed POSIX odc CPIO stream upload
"""

from __future__ import annotations

from dataclasses import dataclass, field
import gzip
import http.client
import io
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import logging
from pathlib import Path
import plistlib
import secrets
import select
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from typing import Callable, Iterable, Optional, Sequence

from .names import dns_label
from .archive import (
    DEFAULT_MAX_EXTRACT_BYTES,
    StreamingArchiveExtractor,
    decode_upload_body,
    extract_share_archive,
    frame_zlib,
    iter_share_archive_frames,
    pack_share_archive,
    total_paths_size,
    upload_archive_complete,
    uti_for_path,
)

LOG = logging.getLogger(__name__)

MEDIA_CAPABILITIES_JSON = (
    b'{"Version":1,"Codecs":{"hvc1":{"Profiles":{"Main":{"MaxLevel":153}}}},'
    b'"ContainerFormats":{"public.heic":{},"public.jpeg":{},"public.png":{}}}'
)


@dataclass(frozen=True)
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


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True
    daemon_threads = True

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
        on_upload_start: Optional[Callable[[str, str, int, Callable[[], None]], None]] = None,
        on_upload_end: Optional[Callable[[str, str, bool, str], None]] = None,
        on_received_upload: Optional[Callable[[str, list[Path], str], None]] = None,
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
        try:
            self.server_bind()
            self.server_activate()
        except BaseException:
            self.server_close()
            raise
        self.ssl_context = ssl_context

    def finish_request(self, request, client_address) -> None:
        """TLS handshake in the connection's own thread.

        With the listening socket wrapped, every handshake ran inside accept() on the one
        serving thread, so a peer that stalled in its handshake held back every later connection.
        """
        if self.ssl_context is None:
            super().finish_request(request, client_address)
            return
        _tune_tcp_socket(request)
        request.settimeout(TLS_HANDSHAKE_TIMEOUT)
        try:
            tls = self.ssl_context.wrap_socket(request, server_side=True)
        except (OSError, ssl.SSLError) as exc:
            LOG.debug("TLS handshake with %s failed: %s", client_address[0], exc)
            return
        try:
            tls.settimeout(None)
            self.RequestHandlerClass(tls, client_address, self)
        finally:
            try:
                tls.close()
            except OSError:
                pass


TLS_HANDSHAKE_TIMEOUT = 20.0
# The body stops arriving this long before the receiver checks whether the archive is whole.
UPLOAD_STALL_CHECK = 1.5
# After answering an upload early, how long the end of its body may still take to arrive.
UPLOAD_TAIL_WAIT = 5.0
MAX_BODY = DEFAULT_MAX_EXTRACT_BYTES
MAX_META_BODY = 32 * 1024 * 1024  # 32 MiB cap for /Discover and /Ask plists
_TCP_BUF_SIZE = 1024 * 1024


def _tune_tcp_socket(sock: socket.socket) -> None:
    """Low-latency, high-throughput TCP tuning for AWDL's variable-RTT link."""
    for level, opt, val in (
        (socket.IPPROTO_TCP, socket.TCP_NODELAY, 1),
        (socket.SOL_SOCKET, socket.SO_RCVBUF, _TCP_BUF_SIZE),
        (socket.SOL_SOCKET, socket.SO_SNDBUF, _TCP_BUF_SIZE),
    ):
        try:
            sock.setsockopt(level, opt, val)
        except OSError:
            pass


class _BodyReader:
    """Reads a request body straight from the (TLS) socket, without blocking past a stall.

    The handler's rfile is unbuffered (rbufsize 0), so nothing of the body sits in a Python
    buffer that select() cannot see: the socket and the TLS layer's pending bytes are all of it.
    """

    def __init__(self, conn: socket.socket) -> None:
        self.conn = conn
        self.buf = bytearray()  # read from the socket, not consumed yet (the next request too)
        self.eof = False
        self.reset()

    def reset(self) -> None:
        """Per request: forget the last body (bytes already read stay in buf)."""
        self.chunks: list[bytes] = []
        self.size = 0
        self._state = "size"  # size | data | crlf | trailer | done
        self._remaining = 0
        self._partial = bytearray()

    def _readable(self, timeout: Optional[float]) -> bool:
        pending = getattr(self.conn, "pending", None)
        if pending is not None and pending() > 0:
            return True
        ready, _w, _x = select.select([self.conn], [], [], timeout)
        return bool(ready)

    def fill(self, timeout: Optional[float]) -> str:
        """One read: "data", "idle" (nothing within timeout) or "eof"."""
        if self.eof:
            return "eof"
        if not self._readable(timeout):
            return "idle"
        try:
            data = self.conn.recv(65536)
        except ssl.SSLWantReadError:
            return "data"
        except (ConnectionResetError, ssl.SSLEOFError):
            data = b""
        if not data:
            self.eof = True
            return "eof"
        self.buf += data
        return "data"

    def read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            if self.fill(None) == "eof":
                break
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def _parse(self) -> None:
        while True:
            if self._state in ("size", "trailer", "crlf"):
                nl = self.buf.find(b"\n")
                if nl < 0:
                    return
                line = bytes(self.buf[:nl + 1])
                del self.buf[:nl + 1]
                if self._state == "crlf":
                    self._state = "size"
                    if line.strip():
                        raise ValueError(f"no CRLF after a chunk: {line[:16]!r}")
                    continue
                if self._state == "trailer":
                    if line in (b"\r\n", b"\n"):
                        self._state = "done"
                        return
                    continue
                size_str = line.split(b";", 1)[0].strip()
                if not size_str:
                    continue
                n = int(size_str, 16)
                if n == 0:
                    self._state = "trailer"
                    continue
                if self.size + n > MAX_BODY:
                    raise ValueError("chunked body too large")
                self._remaining = n
                self._state = "data"
            elif self._state == "data":
                if not self.buf:
                    return
                take = min(self._remaining, len(self.buf))
                self._partial += self.buf[:take]
                del self.buf[:take]
                self._remaining -= take
                if self._remaining == 0:
                    self.chunks.append(bytes(self._partial))
                    self.size += len(self._partial)
                    self._partial = bytearray()
                    self._state = "crlf"
            else:
                return

    def body(self) -> bytes:
        return b"".join(self.chunks) + bytes(self._partial)

    def read_chunked(self, on_stall: Optional[Callable[[bytes], bool]] = None,
                     stall_after: float = UPLOAD_STALL_CHECK) -> str:
        """Read chunks until the end chunk ("end"), EOF ("eof") or, when the body stalls and
        on_stall says what came is enough, "complete" (the end chunk may still follow)."""
        checked_at = -1
        while True:
            self._parse()
            if self._state == "done":
                return "end"
            how = self.fill(stall_after if on_stall else None)
            if how == "eof":
                self._parse()
                return "end" if self._state == "done" else "eof"
            if how == "idle" and on_stall is not None:
                have = self.size + len(self._partial)
                if have != checked_at:
                    checked_at = have
                    if on_stall(self.body()):
                        return "complete"

    def drain_chunked(self, timeout: float) -> bool:
        """After an early answer: consume the rest of the body; True once its end chunk came."""
        deadline = time.monotonic() + timeout
        while True:
            self._parse()
            if self._state == "done":
                return True
            left = deadline - time.monotonic()
            if left <= 0 or self.fill(left) == "eof":
                self._parse()
                return self._state == "done"

    def stream_exact(
        self,
        n: int,
        on_data: Callable[[bytes], bool],
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> str:
        """Stream exactly n bytes directly to on_data(chunk) without buffering the whole body."""
        rem = n
        while rem > 0:
            if cancel_check is not None and cancel_check():
                return "cancelled"
            if not self.buf:
                how = self.fill(1.0)
                if how == "eof":
                    return "eof"
                if how == "idle":
                    continue
            take = min(rem, len(self.buf))
            piece = bytes(self.buf[:take])
            del self.buf[:take]
            rem -= take
            self.size += take
            if on_data(piece):
                if rem == 0:
                    return "end"
                return "complete"
        return "end"

    def stream_chunked(
        self,
        on_data: Callable[[bytes], bool],
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> str:
        """Stream an HTTP/1.1 chunked body directly to on_data(chunk) in O(1) memory.

        Returns "end" when the zero-length terminator chunk arrived, "complete" when
        on_data() reported that the archive trailer arrived before the end chunk,
        "cancelled" if cancelled, or "eof" on premature EOF.
        """
        while True:
            if cancel_check is not None and cancel_check():
                return "cancelled"
            # Parse all available framing and emit payload slices immediately.
            while True:
                if self._state in ("size", "trailer", "crlf"):
                    nl = self.buf.find(b"\n")
                    if nl < 0:
                        break
                    line = bytes(self.buf[: nl + 1])
                    del self.buf[: nl + 1]
                    if self._state == "crlf":
                        self._state = "size"
                        if line.strip():
                            raise ValueError(f"no CRLF after a chunk: {line[:16]!r}")
                        continue
                    if self._state == "trailer":
                        if line in (b"\r\n", b"\n"):
                            self._state = "done"
                            return "end"
                        continue
                    size_str = line.split(b";", 1)[0].strip()
                    if not size_str:
                        continue
                    n = int(size_str, 16)
                    if n == 0:
                        self._state = "trailer"
                        continue
                    if self.size + n > MAX_BODY:
                        raise ValueError("chunked body too large")
                    self._remaining = n
                    self._state = "data"
                elif self._state == "data":
                    if not self.buf:
                        break
                    take = min(self._remaining, len(self.buf))
                    piece = bytes(self.buf[:take])
                    del self.buf[:take]
                    self._remaining -= take
                    self.size += take
                    if self._remaining == 0:
                        self._state = "crlf"
                    if on_data(piece):
                        # Drain any immediately-buffered end chunk (0\r\n\r\n) before deciding.
                        self._parse_non_data_end()
                        return "end" if self._state == "done" else "complete"
                else:
                    return "end"

            how = self.fill(1.0)
            if how == "eof":
                self._parse_non_data_end()
                return "end" if self._state == "done" else "eof"

    def _parse_non_data_end(self) -> None:
        """Consume already-buffered CRLF + 0\\r\\n\\r\\n terminator if present."""
        while self._state in ("crlf", "size", "trailer"):
            nl = self.buf.find(b"\n")
            if nl < 0:
                return
            line = bytes(self.buf[: nl + 1])
            del self.buf[: nl + 1]
            if self._state == "crlf":
                self._state = "size"
                if line.strip():
                    return
            elif self._state == "size":
                size_str = line.split(b";", 1)[0].strip()
                if not size_str:
                    continue
                try:
                    n = int(size_str, 16)
                except ValueError:
                    return
                if n == 0:
                    self._state = "trailer"
                else:
                    # Restore unconsumed data chunk header; stop peeking.
                    self.buf[:0] = line
                    return
            elif self._state == "trailer":
                if line in (b"\r\n", b"\n"):
                    self._state = "done"
                    return


class _ReaderIO(io.RawIOBase):
    """The handler's rfile: the request line and headers come out of the body reader's buffer
    first, so bytes it read past a body (a pipelined request) are not lost."""

    def __init__(self, reader: _BodyReader) -> None:
        super().__init__()
        self.reader = reader

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        r = self.reader
        if not r.buf and r.fill(None) == "eof":
            return 0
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

    def _read_body(self) -> bytes:
        self._body_how = "length"
        self._body_reader = self._reader
        self._reader.reset()
        cl = self.headers.get("Content-Length")
        if cl is not None:
            length = int(cl)
            if length < 0 or length > MAX_BODY:
                raise ValueError("invalid Content-Length")
            return self._body_reader.read_exact(length)
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            on_stall = None
            if self.path == "/Upload":
                enc = self.headers.get("Content-Encoding", "")
                started = time.monotonic()

                def on_stall(body: bytes) -> bool:
                    whole = upload_archive_complete(body, enc)
                    LOG.log(logging.INFO if whole else logging.DEBUG,
                            "Upload stalled %.1f s after the start at %d bytes; archive %s",
                            time.monotonic() - started, len(body),
                            "complete: answering now" if whole else "not complete yet")
                    return whole
            self._body_how = self._body_reader.read_chunked(on_stall)
            return self._body_reader.body()
        self._body_how = "none"
        return b""

    def _send_plist(self, status: int, payload: dict) -> None:
        body = plistlib.dumps(payload, fmt=plistlib.FMT_BINARY)
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_empty(self, status: int) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        server: _IPv6ThreadingHTTPServer = self.server  # type: ignore[assignment]
        t0 = time.monotonic()
        if server.on_peer_addr:
            try:
                server.on_peer_addr(self.client_address[0])
            except Exception as exc:
                LOG.debug("on_peer_addr hook error: %s", exc)
            if time.monotonic() - t0 > 0.5:
                LOG.warning("%s from %s: the peer hook took %.1f s before the body was read",
                            self.path, self.client_address[0], time.monotonic() - t0)
        if self.path == "/Upload":
            self._handle_streaming_upload(server, t0)
            return
        try:
            body = self._read_body()
        except Exception as exc:
            LOG.warning("Failed to read request body for %s: %s", self.path, exc)
            self._send_empty(400)
            return

        status, payload = share_response(server, self.path, self.headers, body,
                                           self.client_address[0], how=self._body_how,
                                           took=time.monotonic() - t0)
        if payload is None:
            self._send_empty(status)
        else:
            self._send_plist(status, payload)

    def _handle_streaming_upload(self, server: _IPv6ThreadingHTTPServer, t0: float) -> None:
        """Stream POST /Upload directly to disk in O(1) RAM and answer as soon as TRAILER!!! arrives."""
        remote_addr = self.client_address[0]
        enc = self.headers.get("Content-Encoding", "") or ""
        cl = self.headers.get("Content-Length")
        te = self.headers.get("Transfer-Encoding", "").lower()
        total_hdr = 0
        try:
            total_hdr = int(self.headers.get("TotalBytes") or 0)
        except ValueError:
            total_hdr = 0

        self._reader.reset()
        if cl is None and "chunked" not in te:
            LOG.info("Upload: 0 bytes (no body) from %s", remote_addr)
            self._send_empty(200)
            return
        if cl is not None:
            try:
                content_length = int(cl)
            except ValueError:
                self._send_empty(400)
                return
            if content_length < 0 or content_length > MAX_BODY:
                self._send_empty(400)
                return
            if content_length == 0:
                self._send_empty(200)
                return
        else:
            content_length = None

        upload_id = secrets.token_hex(6)
        cancelled = threading.Event()

        def _cancel() -> None:
            cancelled.set()
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        if server.on_upload_start is not None:
            try:
                server.on_upload_start(upload_id, remote_addr, total_hdr, _cancel)
            except Exception as exc:
                LOG.debug("on_upload_start error: %s", exc)

        last_prog = [0.0]

        def _on_prog(wire_bytes: int) -> None:
            if server.on_upload_progress is None:
                return
            now = time.monotonic()
            if now - last_prog[0] >= 0.2:
                last_prog[0] = now
                try:
                    server.on_upload_progress(upload_id, remote_addr, wire_bytes, total_hdr)
                except Exception as exc:
                    LOG.debug("on_upload_progress error: %s", exc)

        sample = bytearray()
        sample_limit = 256 * 1024 if server.keep_failed_dir is not None else 32
        extractor = StreamingArchiveExtractor(
            server.receive_dir,
            content_encoding=enc,
            max_total_bytes=MAX_BODY,
            on_progress=_on_prog,
        )

        def _feed(chunk: bytes) -> bool:
            if len(sample) < sample_limit:
                sample.extend(chunk[: sample_limit - len(sample)])
            return extractor.feed(chunk)

        try:
            if content_length is not None:
                how = self._reader.stream_exact(content_length, _feed, cancelled.is_set)
            else:
                how = self._reader.stream_chunked(_feed, cancelled.is_set)
            if how == "cancelled":
                extractor.abort()
                self.close_connection = True
                if server.on_upload_end is not None:
                    server.on_upload_end(upload_id, remote_addr, False, "cancelled")
                return
            extracted = extractor.finish()
        except Exception as exc:
            extractor.abort()
            LOG.warning("Upload extraction rejected from %s after %d bytes: %s",
                        remote_addr, extractor.wire_bytes, exc)
            if server.keep_failed_dir is not None and sample:
                _keep_failed_upload(server.keep_failed_dir, self.headers, bytes(sample))
            self._send_empty(400)
            self.close_connection = True
            if server.on_upload_end is not None:
                server.on_upload_end(upload_id, remote_addr, False, str(exc))
            return

        took = time.monotonic() - t0
        LOG.info(
            "Upload: %d bytes (%d extracted), Content-Type %r, Content-Encoding %r, "
            "Transfer-Encoding %r, TotalBytes %r, body ended by %s after %.1f s, first bytes %s",
            extractor.wire_bytes, extractor.extracted_bytes,
            self.headers.get("Content-Type", ""), enc, self.headers.get("Transfer-Encoding", ""),
            self.headers.get("TotalBytes"), how, took, bytes(sample[:16]).hex(),
        )
        if server.on_upload_progress is not None:
            try:
                server.on_upload_progress(upload_id, remote_addr, extractor.wire_bytes,
                                          total_hdr or extractor.wire_bytes)
            except Exception:
                pass
        LOG.info("Received %d file(s) into %s", len(extracted), server.receive_dir)
        # Answer 200 immediately once the archive is safely flushed on disk so the sender
        # does not block while files are moved into the user's Downloads folder.
        self._send_empty(200)
        self.wfile.flush()
        if server.on_received:
            server.on_received(extracted)
        if server.on_received_upload:
            server.on_received_upload(upload_id, extracted, remote_addr)
        elif server.on_received_from:
            server.on_received_from(extracted, remote_addr)
        if server.on_upload_end is not None:
            server.on_upload_end(upload_id, remote_addr, True, "")

        if how == "complete" and content_length is None:
            t1 = time.monotonic()
            ended = self._reader.drain_chunked(UPLOAD_TAIL_WAIT)
            LOG.info("Upload body %s %.1f s after the answer",
                     "ended" if ended else "still open (closing the connection)", time.monotonic() - t1)
            if not ended:
                self.close_connection = True
        elif how == "complete":
            self.close_connection = True

    def _upload_answered_early(self, server, body: bytes, enc: str) -> None:
        """The archive came whole but the body did not end: keep the files, answer 200 now,
        then wait a while for the end chunk so the connection stays usable; else close it."""
        LOG.info("Upload: %d bytes, TotalBytes %r, body ended by complete archive (no end chunk "
                 "yet), first bytes %s", len(body), self.headers.get("TotalBytes"), body[:16].hex())
        try:
            extracted = extract_share_archive(decode_upload_body(body, enc), server.receive_dir)
        except Exception as exc:
            LOG.warning("Upload extraction rejected: %s", exc)
            self._send_empty(400)
            self.close_connection = True
            return
        LOG.info("Received %d file(s) into %s (answered before the end of the body)",
                 len(extracted), server.receive_dir)
        if server.on_received:
            server.on_received(extracted)
        self._send_empty(200)
        self.wfile.flush()
        t1 = time.monotonic()
        ended = self._body_reader.drain_chunked(UPLOAD_TAIL_WAIT)
        LOG.info("Upload body %s %.1f s after the answer",
                 "ended" if ended else "still open (closing the connection)", time.monotonic() - t1)
        if not ended:
            self.close_connection = True


def share_response(ctx, path: str, headers, body: bytes, remote_addr: str,
                     how: str = "", took: float = 0.0) -> tuple[int, Optional[dict]]:
    """The receiver's answer to one AWDL request, whatever carried it (HTTPS or HTTP/3).

    ctx has computer_name, model_name, receive_dir, ask_callback, on_received and
    keep_failed_dir. Returns the status and a plist payload (None: an empty body).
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
            req = plistlib.loads(body) if body else {}
        except Exception:
            return 400, None
        _log_ask(req)
        files_list = list(req.get("Files", []))
        total_bytes = sum(int(f.get("FileSize", 0) or 0) for f in files_list if isinstance(f, dict))
        offer = IncomingOffer(
            sender_name=str(req.get("SenderComputerName", "Unknown")),
            sender_model=str(req.get("SenderModelName", "Unknown")),
            files=files_list,
            remote_addr=remote_addr,
            items=list(req.get("Items", [])),
            icon=_ask_icon(req),
            transfer_id=str(req.get("TransferID", "")),
            total_bytes=total_bytes,
            sender_id=str(req.get("SenderID", "")),
        )
        accepted = False
        try:
            accepted = bool(ctx.ask_callback(offer))
        except Exception as exc:
            LOG.warning("Ask callback raised error: %s", exc)
        if not accepted:
            return 401, None
        return 200, {"ReceiverModelName": ctx.model_name, "ReceiverComputerName": ctx.computer_name}
    if path == "/Upload":
        enc = headers.get("Content-Encoding", "") or ""
        LOG.info(
            "Upload: %d bytes, Content-Type %r, Content-Encoding %r, Transfer-Encoding %r, "
            "TotalBytes %r, body ended by %s after %.1f s, first bytes %s",
            len(body), headers.get("Content-Type", ""), enc, headers.get("Transfer-Encoding", ""),
            headers.get("TotalBytes"), how, took, body[:16].hex(),
        )
        if not body:
            return 200, None
        try:
            extracted = extract_share_archive(decode_upload_body(body, enc), ctx.receive_dir)
        except Exception as exc:
            LOG.warning("Upload extraction rejected: %s", exc)
            if ctx.keep_failed_dir is not None:
                _keep_failed_upload(ctx.keep_failed_dir, headers, body)
            return 400, None
        LOG.info("Received %d file(s) into %s", len(extracted), ctx.receive_dir)
        if ctx.on_received:
            ctx.on_received(extracted)
        on_from = getattr(ctx, "on_received_from", None)
        if on_from:
            on_from(extracted, remote_addr)
        return 200, None
    return 404, None


def _ask_icon(req: dict) -> bytes:
    """The thumbnail of an /Ask: the request's FileIcon, else the first file's."""
    icon = req.get("FileIcon")
    if isinstance(icon, (bytes, bytearray)) and icon:
        return bytes(icon)
    for f in req.get("Files", []):
        if isinstance(f, dict) and isinstance(f.get("FileIcon"), (bytes, bytearray)) and f["FileIcon"]:
            return bytes(f["FileIcon"])
    return b""


def _log_ask(req: dict) -> None:
    """The /Ask fields that shape the upload (no icon, no signed record data)."""
    try:
        keys = sorted(str(k) for k in req)
        files = [
            {k: v for k, v in f.items() if k != "FileIcon" and not isinstance(v, (bytes, bytearray))}
            for f in req.get("Files", []) if isinstance(f, dict)
        ]
        LOG.info("Ask keys %s; files %s; ConvertMediaFormats %r", keys, files, req.get("ConvertMediaFormats"))
    except Exception as exc:  # logging only
        LOG.debug("Ask logging failed: %s", exc)


_KEEP_MAX = 8  # uploads kept per directory; a refusing phone retries several times a minute


def _keep_failed_upload(keep: Path, headers, body: bytes) -> None:
    """Keep an upload we could not unpack (it is the sender's file: results only)."""
    try:
        keep.mkdir(parents=True, exist_ok=True)
        if len(list(keep.glob("upload-*.bin"))) >= _KEEP_MAX:
            LOG.info("Not keeping another upload: %d already in %s", _KEEP_MAX, keep)
            return
        stem = keep / f"upload-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"
        stem.with_suffix(".bin").write_bytes(body)
        stem.with_suffix(".headers.txt").write_text(str(headers))
        LOG.warning("Kept the upload for analysis: %s.bin", stem)
    except Exception as exc:
        LOG.debug("could not keep the upload: %s", exc)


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
        on_upload_start: Optional[Callable[[str, str, int, Callable[[], None]], None]] = None,
        on_upload_end: Optional[Callable[[str, str, bool, str], None]] = None,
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

    def connect(self) -> None:
        # Name the stage that failed: a TCP connect that times out is the link (AWDL), a TLS
        # handshake that does is the peer refusing us.
        t0 = time.monotonic()
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        _tune_tcp_socket(sock)
        sock.settimeout(self.timeout)
        try:
            sock.connect((self._raw_ipv6, self.port, 0, self._ifindex))
        except OSError as exc:
            sock.close()
            raise OSError(f"TCP connect to port {self.port} failed after "
                          f"{time.monotonic() - t0:.1f} s: {exc}") from exc
        t1 = time.monotonic()
        LOG.debug("TCP connected to port %d in %.2f s", self.port, t1 - t0)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self._raw_ipv6)
        except OSError as exc:
            sock.close()
            raise OSError(f"TLS handshake failed after {time.monotonic() - t1:.1f} s "
                          f"(TCP was up): {exc}") from exc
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

    def _get_conn(self) -> _ScopedHTTPSConnection:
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
                if attempt == 1 or not reused:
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
        file_entries: list[dict] = []
        for raw in paths:
            p = Path(raw)
            file_entries.append(
                {
                    "FileName": p.name,
                    "FileType": uti_for_path(p),
                    "FileBomPath": f"./{p.name}",
                    "FileIsDirectory": p.is_dir(),
                    "ConvertMediaFormats": False,
                }
            )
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
        """
        if fmt == "gzip":
            archive = pack_share_archive(paths)
            status, _data = self._post("/Upload", archive, "application/x-cpio",
                                       timeout=max(self.timeout, 120.0))
            sent_bytes = len(archive)
        elif fmt == "framed":
            total = total_paths_size(paths)
            frames = iter_share_archive_frames(paths)
            status, sent_bytes = self._post_chunked_stream(
                "/Upload",
                frames,
                {
                    "User-Agent": "AirDrop/1.0",
                    "TotalBytes": str(total),
                    "Content-Type": "application/x-dvzip",
                    "Connection": "keep-alive",
                },
                timeout=max(self.timeout, 300.0),
                total_hint=total,
                progress=progress,
            )
        else:
            raise ValueError(f"unknown upload format {fmt!r}")
        LOG.info("/Upload (%s, %d bytes): HTTP %d", fmt, sent_bytes, status)
        if status != 200:
            raise RuntimeError(f"/Upload failed with HTTP {status}")

    def _post_chunked_stream(
        self,
        path: str,
        chunks: Iterable[bytes],
        headers: dict,
        timeout: float,
        total_hint: int = 0,
        progress: Optional[Callable[[int, int], None]] = None,
    ) -> tuple[int, int]:
        """Stream an iterable of chunks with Transfer-Encoding: chunked (64 KiB slices)."""
        conn = self._get_conn()
        conn.timeout = timeout
        if conn.sock is not None:
            conn.sock.settimeout(timeout)
        sent = 0
        try:
            def _iter():
                nonlocal sent
                for frame in chunks:
                    for off in range(0, len(frame), 0x10000):
                        part = frame[off : off + 0x10000]
                        yield part
                        sent += len(part)
                        if progress is not None:
                            progress(sent, max(total_hint, sent))
            conn.request("POST", path, body=_iter(), headers=headers, encode_chunked=True)
            resp = conn.getresponse()
            data = resp.read()
            LOG.debug("%s: HTTP %d, %d bytes, headers %s", path, resp.status, len(data),
                      dict(resp.getheaders()))
            if resp.will_close:
                self.close()
            return resp.status, sent
        except (http.client.HTTPException, OSError):
            self.close()
            raise

    def _post_chunked(self, path: str, body: bytes, headers: dict, timeout: float,
                      progress: Optional[Callable[[int, int], None]] = None) -> int:
        """POST `body` with Transfer-Encoding: chunked (64 KiB chunks)."""
        status, _sent = self._post_chunked_stream(
            path, [body], headers, timeout, total_hint=len(body), progress=progress
        )
        return status

    def send_files(self, paths: Sequence[Path], fmt: str = "framed",
                   on_asking: Optional[Callable[[dict], None]] = None,
                   progress: Optional[Callable[[int, int], None]] = None) -> dict:
        """Execute full Discover -> Ask -> Upload flow.

        on_asking(discover_reply) is called before the /Ask (the receiver now shows its prompt)."""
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
