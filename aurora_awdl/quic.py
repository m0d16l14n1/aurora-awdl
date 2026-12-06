# SPDX-License-Identifier: GPL-2.0-only
"""AWDL over QUIC (HTTP/3, ALPN "h3").

Provides a streaming HTTP/3 server and client over IPv6 link-local UDP on awdl0:
- advertises "<UUID>._asquic._udp.local." (empty TXT) alongside _airdrop._tcp;
- negotiates QUIC v1, TLS 1.3, ALPN "h3" with CUBIC congestion control and large
  flow-control windows suited to high-throughput peer-to-peer Wi-Fi transfers;
- streams POST /Upload bodies incrementally to disk in O(1) memory, answering 200
  as soon as the CPIO trailer arrives and dispatching blocking /Ask prompts to a
  worker thread so concurrent peers never stall the QUIC event loop;
- streams outgoing uploads over HTTP/3 DATA frames with flow-control pacing and
  live progress callbacks.

Needs aioquic (system package or vendored under aurora_awdl/vendor).
"""

from __future__ import annotations

import asyncio
import errno
import json
import logging
from pathlib import Path
import plistlib
import secrets
import sys
import threading
import time
from typing import Callable, Iterable, Optional

from .archive import DEFAULT_MAX_EXTRACT_BYTES, StreamingArchiveExtractor

LOG = logging.getLogger(__name__)

ASQUIC_SERVICE = "_asquic._udp.local."

# QUIC transport parameters tuned for peer-to-peer AWDL transfers.
QUIC_IDLE_TIMEOUT = 300.0
QUIC_MAX_DATA = 16 * 1024 * 1024
QUIC_MAX_STREAM_DATA = 2 * 1024 * 1024
QUIC_MAX_DATAGRAM_FRAME = 65536
QUIC_CONGESTION_CONTROL = "cubic"
_META_BODY_LIMIT = 32 * 1024 * 1024


def _probe_vendor_paths() -> None:
    """Add bundled aioquic vendor directories to sys.path if not already importable."""
    py_tag = f"site-cp{sys.version_info.major}{sys.version_info.minor}"
    here = Path(__file__).resolve()
    candidates = [
        here.parent / "vendor",
        Path("/usr/lib/aurora-awdl/vendor"),
        here.parent.parent / "vendor",
        here.parent.parent.parent / "out" / "pyvendor-quic" / py_tag,
    ]
    for path in candidates:
        if path.is_dir():
            s = str(path)
            if s not in sys.path:
                sys.path.append(s)


_probe_vendor_paths()

try:  # optional dependency
    from aioquic.asyncio import connect as _quic_connect
    from aioquic.asyncio import serve as _quic_serve
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived, H3Event, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import (
        ConnectionTerminated,
        HandshakeCompleted,
        ProtocolNegotiated,
        QuicEvent,
    )
    HAVE_AIOQUIC = True
except ImportError:  # pragma: no cover - depends on the system
    HAVE_AIOQUIC = False
    QuicConnectionProtocol = object  # type: ignore[assignment,misc]


def quic_available() -> bool:
    return HAVE_AIOQUIC


def _make_config(is_client: bool, cert_path: Optional[Path] = None,
                 key_path: Optional[Path] = None) -> "QuicConfiguration":
    cfg = QuicConfiguration(
        is_client=is_client,
        alpn_protocols=H3_ALPN,
        congestion_control_algorithm=QUIC_CONGESTION_CONTROL,
        idle_timeout=QUIC_IDLE_TIMEOUT,
        max_data=QUIC_MAX_DATA,
        max_stream_data=QUIC_MAX_STREAM_DATA,
        max_datagram_frame_size=QUIC_MAX_DATAGRAM_FRAME,
        verify_mode=0 if is_client else None,
    )
    if is_client:
        cfg.server_name = "aurora"
    elif cert_path is not None and key_path is not None:
        cfg.load_cert_chain(str(cert_path), str(key_path))
    return cfg


class _Headers(dict):
    """Case-insensitive get() over HTTP/3 headers, as share_response expects."""

    def get(self, key, default=None):  # type: ignore[override]
        return super().get(key.lower(), default)


def _safe(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in name)[:60] or "root"


class _Request:
    def __init__(self) -> None:
        self.headers: list[tuple[bytes, bytes]] = []
        self.hdrs: Optional[_Headers] = None
        self.body = bytearray()
        self.started = time.monotonic()
        self.extractor: Optional[StreamingArchiveExtractor] = None
        self.sample = bytearray()
        self.total_hdr = 0
        self.answered = False
        self.cancelled = False
        self.last_prog = 0.0
        self.upload_started = False
        self.upload_id = ""


class _ShareH3Server(QuicConnectionProtocol):  # type: ignore[misc,valid-type]
    ctx = None  # set on a subclass: the receiver context (see share_response)
    log_dir: Optional[Path] = None

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._http: Optional["H3Connection"] = None
        self._requests: dict[int, _Request] = {}
        self._done_streams: set[int] = set()
        self._peer = "?"

    def quic_event_received(self, event: "QuicEvent") -> None:
        if isinstance(event, ProtocolNegotiated):
            LOG.info("QUIC from %s: ALPN %r", self._peer_addr(), event.alpn_protocol)
            if event.alpn_protocol in H3_ALPN:
                self._http = H3Connection(self._quic)
        elif isinstance(event, HandshakeCompleted):
            LOG.info("QUIC from %s: handshake done (%s)", self._peer_addr(),
                     getattr(event, "alpn_protocol", None))
        elif isinstance(event, ConnectionTerminated):
            LOG.info("QUIC from %s: closed, error %s frame %s %r", self._peer_addr(), event.error_code,
                     event.frame_type, event.reason_phrase)
            self.keep_partial("the connection closed")
        if self._http is not None:
            for h3_event in self._http.handle_event(event):
                self._h3_event(h3_event)
        elif hasattr(event, "stream_id") and hasattr(event, "data"):
            LOG.info("QUIC from %s: raw stream %d, %d bytes: %s", self._peer_addr(),
                     event.stream_id, len(event.data), bytes(event.data[:64]).hex())

    def _peer_addr(self) -> str:
        # the server shares one UDP socket (no peername): the address is the connection's network path
        try:
            return str(self._quic._network_paths[0].addr[0])  # type: ignore[attr-defined]
        except Exception:
            return self._peer

    def _begin_streaming_upload(self, stream_id: int, req: _Request, hdrs: _Headers) -> None:
        if self.ctx is None or req.extractor is not None:
            return
        peer = self._peer_addr()
        req.upload_id = f"h3-{secrets.token_hex(6)}"
        enc = hdrs.get("content-encoding", "") or ""
        try:
            req.total_hdr = int(hdrs.get("totalbytes") or 0)
        except ValueError:
            req.total_hdr = 0

        on_start = getattr(self.ctx, "on_upload_start", None)
        if on_start is not None:
            loop = asyncio.get_running_loop()

            def _reset_on_loop() -> None:
                try:
                    self._quic.reset_stream(stream_id, 0x010c)  # H3_REQUEST_CANCELLED
                    self.transmit()
                except Exception:
                    pass

            def _cancel() -> None:
                req.cancelled = True
                try:
                    loop.call_soon_threadsafe(_reset_on_loop)
                except Exception:
                    pass

            try:
                on_start(req.upload_id, peer, req.total_hdr, _cancel)
                req.upload_started = True
            except Exception as exc:
                LOG.debug("HTTP/3 on_upload_start error: %s", exc)

        on_prog = getattr(self.ctx, "on_upload_progress", None)

        def _prog(wire_bytes: int) -> None:
            if on_prog is None:
                return
            now = time.monotonic()
            if now - req.last_prog >= 0.2:
                req.last_prog = now
                try:
                    on_prog(req.upload_id, peer, wire_bytes, req.total_hdr)
                except Exception:
                    pass

        req.extractor = StreamingArchiveExtractor(
            self.ctx.receive_dir,
            content_encoding=enc,
            max_total_bytes=DEFAULT_MAX_EXTRACT_BYTES,
            on_progress=_prog,
        )

    def _h3_event(self, event: "H3Event") -> None:
        if isinstance(event, HeadersReceived):
            if event.stream_id in self._done_streams:
                return
            req = self._requests.setdefault(event.stream_id, _Request())
            req.headers.extend(event.headers)
            hdrs = _Headers((k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in req.headers)
            req.hdrs = hdrs
            if hdrs.get(":method") == "POST" and hdrs.get(":path") == "/Upload" and self.ctx is not None:
                self._begin_streaming_upload(event.stream_id, req, hdrs)
            if event.stream_ended:
                self._finish_stream(event.stream_id)
        elif isinstance(event, DataReceived):
            if event.stream_id in self._done_streams:
                return
            req = self._requests.setdefault(event.stream_id, _Request())
            if req.answered:
                return
            if req.extractor is not None:
                if req.cancelled:
                    self._abort_upload(event.stream_id, req, "cancelled")
                    return
                if len(req.sample) < 65536:
                    req.sample.extend(event.data[: 65536 - len(req.sample)])
                try:
                    done = req.extractor.feed(event.data)
                except Exception as exc:
                    self._fail_upload(event.stream_id, req, exc, stream_ended=event.stream_ended)
                    return
                if done:
                    self._complete_upload(event.stream_id, req, stream_ended=event.stream_ended)
                    return
            else:
                if len(req.body) + len(event.data) <= _META_BODY_LIMIT:
                    req.body += event.data
            if event.stream_ended:
                self._finish_stream(event.stream_id)

    def _complete_upload(self, stream_id: int, req: _Request, stream_ended: bool) -> None:
        assert req.extractor is not None
        peer = self._peer_addr()
        hdrs = req.hdrs or _Headers()
        try:
            extracted = req.extractor.finish()
        except Exception as exc:
            self._fail_upload(stream_id, req, exc, stream_ended=stream_ended)
            return
        req.answered = True
        self._done_streams.add(stream_id)
        self._requests.pop(stream_id, None)
        took = time.monotonic() - req.started
        LOG.info("HTTP/3 /Upload from %s: %d bytes (%d extracted), ended=%s after %.1f s",
                 peer, req.extractor.wire_bytes, req.extractor.extracted_bytes, stream_ended, took)
        self._keep(stream_id, hdrs, bytes(req.sample), body_len_override=req.extractor.wire_bytes)
        self._send_reply(stream_id, "/Upload", 200, None)
        on_prog = getattr(self.ctx, "on_upload_progress", None)
        if on_prog is not None:
            try:
                on_prog(req.upload_id, peer, req.extractor.wire_bytes, req.total_hdr or req.extractor.wire_bytes)
            except Exception:
                pass
        if getattr(self.ctx, "on_received", None):
            self.ctx.on_received(extracted)
        if getattr(self.ctx, "on_received_upload", None):
            self.ctx.on_received_upload(req.upload_id, extracted, peer)
        elif getattr(self.ctx, "on_received_from", None):
            self.ctx.on_received_from(extracted, peer)
        if req.upload_started and getattr(self.ctx, "on_upload_end", None):
            self.ctx.on_upload_end(req.upload_id, peer, True, "")

    def _fail_upload(self, stream_id: int, req: _Request, exc: Exception, stream_ended: bool = True) -> None:
        peer = self._peer_addr()
        hdrs = req.hdrs or _Headers()
        assert req.extractor is not None
        wire = req.extractor.wire_bytes
        req.extractor.abort()
        req.answered = True
        self._done_streams.add(stream_id)
        self._requests.pop(stream_id, None)
        LOG.warning("HTTP/3 /Upload rejected from %s after %d bytes: %s", peer, wire, exc)
        self._keep(stream_id, hdrs, bytes(req.sample), partial=not stream_ended, body_len_override=wire)
        if self.ctx is not None and getattr(self.ctx, "keep_failed_dir", None) is not None and req.sample:
            from .http_proto import _keep_failed_upload
            _keep_failed_upload(self.ctx.keep_failed_dir, hdrs, bytes(req.sample))
        if req.upload_started and getattr(self.ctx, "on_upload_end", None):
            self.ctx.on_upload_end(req.upload_id, peer, False, str(exc))
        self._send_reply(stream_id, "/Upload", 400, None)

    def _abort_upload(self, stream_id: int, req: _Request, why: str) -> None:
        if req.extractor is not None:
            req.extractor.abort()
        req.answered = True
        self._done_streams.add(stream_id)
        self._requests.pop(stream_id, None)
        if req.upload_started and getattr(self.ctx, "on_upload_end", None):
            self.ctx.on_upload_end(req.upload_id, self._peer_addr(), False, why)

    def keep_partial(self, why: str) -> None:
        """Requests whose stream never ended: kept too (a sender may hold back the end, as over TCP)."""
        for sid, req in list(self._requests.items()):
            hdrs = req.hdrs or _Headers((k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in req.headers)
            if req.extractor is not None:
                body_len = req.extractor.wire_bytes
                body_bytes = bytes(req.sample)
                req.extractor.abort()
                if req.upload_started and getattr(self.ctx, "on_upload_end", None):
                    self.ctx.on_upload_end(req.upload_id, self._peer_addr(), False, why)
            else:
                body_len = len(req.body)
                body_bytes = bytes(req.body)
            LOG.info("HTTP/3 %s %s from %s: %d bytes, stream not ended when %s, after %.1f s",
                     hdrs.get(":method", "?"), hdrs.get(":path", "?"), self._peer_addr(), body_len,
                     why, time.monotonic() - req.started)
            self._keep(sid, hdrs, body_bytes, partial=True, body_len_override=body_len)
        self._requests.clear()

    def _finish_stream(self, stream_id: int) -> None:
        if stream_id in self._done_streams:
            return
        req = self._requests.get(stream_id)
        if req is None or req.answered:
            return
        if req.extractor is not None:
            if req.extractor.wire_bytes == 0:
                req.answered = True
                self._done_streams.add(stream_id)
                self._requests.pop(stream_id, None)
                if req.upload_started and getattr(self.ctx, "on_upload_end", None):
                    self.ctx.on_upload_end(req.upload_id, self._peer_addr(), True, "")
                self._send_reply(stream_id, "/Upload", 200, None)
                return
            self._complete_upload(stream_id, req, stream_ended=True)
            return
        self._done_streams.add(stream_id)
        self._requests.pop(stream_id, None)
        hdrs = req.hdrs or _Headers((k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in req.headers)
        method, path = hdrs.get(":method", "?"), hdrs.get(":path", "?")
        body = bytes(req.body)
        peer = self._peer_addr()
        took = time.monotonic() - req.started
        LOG.info("HTTP/3 %s %s from %s: %d bytes, headers %s", method, path, peer,
                 len(body), {k: v for k, v in hdrs.items() if not k.startswith(":")})
        self._keep(stream_id, hdrs, body)
        if method != "POST" or self.ctx is None:
            self._send_reply(stream_id, path, 404, None)
            return
        # Run share_response off the event loop so blocking /Ask user prompts never stall QUIC ACKs
        # or other concurrent peers.
        loop = asyncio.get_running_loop()
        loop.create_task(self._dispatch_post(stream_id, path, hdrs, body, peer, took))

    async def _dispatch_post(self, stream_id: int, path: str, hdrs: _Headers,
                             body: bytes, peer: str, took: float) -> None:
        from .http_proto import share_response
        loop = asyncio.get_running_loop()
        status, payload = 500, None
        try:
            status, payload = await loop.run_in_executor(
                None, lambda: share_response(self.ctx, path, hdrs, body, peer, how="h3", took=took)
            )
        except Exception as exc:
            LOG.warning("HTTP/3 %s failed: %s", path, exc)
            status, payload = 500, None
        self._send_reply(stream_id, path, status, payload)

    def _send_reply(self, stream_id: int, path: str, status: int, payload: Optional[dict]) -> None:
        if self._http is None:
            return
        body = plistlib.dumps(payload, fmt=plistlib.FMT_BINARY) if payload is not None else b""
        try:
            self._http.send_headers(stream_id, [
                (b":status", str(status).encode()),
                (b"content-type", b"application/octet-stream"),
                (b"content-length", str(len(body)).encode()),
            ])
            self._http.send_data(stream_id, body, end_stream=True)
            self.transmit()
            LOG.info("HTTP/3 %s: answered %d (%d bytes)", path, status, len(body))
        except Exception as exc:
            LOG.debug("HTTP/3 %s reply failed (connection closed?): %s", path, exc)

    def _keep(self, stream_id: int, hdrs: dict, body: bytes, partial: bool = False,
              body_len_override: Optional[int] = None) -> None:
        """Every request as it came (results only: it holds the sender's records and files)."""
        if self.log_dir is None:
            return
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            stem = self.log_dir / (f"h3-{time.strftime('%H%M%S')}-{secrets.token_hex(2)}-"
                                   f"s{stream_id}-{_safe(hdrs.get(':path', '?'))}")
            stem = stem.with_name(stem.name.replace(".", "_"))  # with_suffix must not eat a dot in the path
            stem.with_suffix(".json").write_text(json.dumps(
                {"peer": self._peer_addr(), "headers": dict(hdrs),
                 "body_len": body_len_override if body_len_override is not None else len(body),
                 "stream_ended": not partial}, indent=1))
            stem.with_suffix(".bin").write_bytes(body)
        except OSError as exc:
            LOG.debug("could not keep the HTTP/3 request: %s", exc)


class ShareQuicServer:
    """HTTP/3 AWDL receiver on its own thread and asyncio loop."""

    def __init__(self, bind_ipv6: str, ifname: str, port: int, cert_path: Path, key_path: Path,
                 ctx, log_dir: Optional[Path] = None) -> None:
        if not HAVE_AIOQUIC:
            raise RuntimeError("aioquic is not installed")
        self.bind = f"{bind_ipv6}%{ifname}" if bind_ipv6.startswith("fe80") else bind_ipv6
        self.port = port
        self.cert_path, self.key_path = cert_path, key_path
        self.ctx, self.log_dir = ctx, log_dir
        self.actual_port = port
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._ready = threading.Event()
        self._server = None
        self._error: Optional[BaseException] = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="awdl-h3", daemon=True)
        self._thread.start()
        self._ready.wait(10)
        if self._error is not None:
            raise RuntimeError(f"HTTP/3 server did not start: {self._error}")

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        proto = type("_Bound", (_ShareH3Server,), {"ctx": self.ctx, "log_dir": self.log_dir})
        try:
            config = _make_config(is_client=False, cert_path=self.cert_path, key_path=self.key_path)
            if self.log_dir is not None:  # frames per connection (no payloads): close reasons, stream ends
                from aioquic.quic.logger import QuicFileLogger
                qlog = self.log_dir / "qlog"
                qlog.mkdir(parents=True, exist_ok=True)
                config.quic_logger = QuicFileLogger(str(qlog))
            deadline = time.monotonic() + 5.0
            while True:  # a link-local address is not bindable until duplicate address detection ends
                try:
                    self._server = loop.run_until_complete(
                        _quic_serve(self.bind, self.port, configuration=config, create_protocol=proto))
                    break
                except OSError as exc:
                    if exc.errno != errno.EADDRNOTAVAIL or time.monotonic() > deadline:
                        raise
                    LOG.info("HTTP/3: [%s] not usable yet (tentative?), again in 0.5 s", self.bind)
                    time.sleep(0.5)
            sock = self._server._transport.get_extra_info("socket")  # type: ignore[attr-defined]
            self.actual_port = sock.getsockname()[1]
        except BaseException as exc:  # noqa: BLE001 - reported to start()
            LOG.warning("HTTP/3 server on [%s]:%d did not start: %r", self.bind, self.port, exc)
            self._error = exc
            self._ready.set()
            return
        LOG.info("HTTP/3 listening on [%s]:%d (UDP)", self.bind, self.actual_port)
        self._ready.set()
        loop.run_forever()
        for proto_obj in list(getattr(self._server, "_protocols", {}).values()):
            if hasattr(proto_obj, "keep_partial"):
                proto_obj.keep_partial("the receiver stopped")
        self._server.close()
        loop.run_until_complete(asyncio.sleep(0.05))  # let the transport close
        loop.close()

    def stop(self) -> None:
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread is not None:
            self._thread.join(timeout=3.0)


class _H3Client(QuicConnectionProtocol):  # type: ignore[misc,valid-type]
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._http = H3Connection(self._quic)
        self._waiters: dict[int, asyncio.Future] = {}
        self._resp: dict[int, tuple[list, bytearray]] = {}
        self._h3_closed = False
        self._close_code: Optional[int] = None
        self._close_reason: str = ""

    def quic_event_received(self, event: "QuicEvent") -> None:
        if isinstance(event, ProtocolNegotiated):
            LOG.info("HTTP/3 client: ALPN %r", event.alpn_protocol)
        elif isinstance(event, HandshakeCompleted):
            LOG.info("HTTP/3 client: handshake done (ALPN %r, resumed %s)", event.alpn_protocol,
                     event.session_resumed)
        if isinstance(event, ConnectionTerminated):
            self._h3_closed = True
            self._close_code = event.error_code
            self._close_reason = event.reason_phrase or ""
            LOG.info("QUIC closed by the peer: error 0x%x frame %s %r", event.error_code,
                     event.frame_type, event.reason_phrase)
            err = ConnectionError(f"QUIC closed (0x{event.error_code:x}): {event.reason_phrase!r}")
            for fut in self._waiters.values():
                if not fut.done():
                    fut.set_exception(err)
        for h3_event in self._http.handle_event(event):
            sid = getattr(h3_event, "stream_id", None)
            if sid not in self._waiters:
                continue
            hdrs, body = self._resp.setdefault(sid, ([], bytearray()))
            if isinstance(h3_event, HeadersReceived):
                hdrs.extend(h3_event.headers)
            elif isinstance(h3_event, DataReceived):
                body += h3_event.data
            if getattr(h3_event, "stream_ended", False) and not self._waiters[sid].done():
                self._waiters[sid].set_result(self._resp.pop(sid))

    async def request(self, path: str, body: bytes, headers: dict, authority: str) -> tuple[int, dict, bytes]:
        if self._h3_closed:
            raise ConnectionError(f"QUIC already closed (0x{self._close_code or 0:x}): {self._close_reason!r}")
        sid = self._quic.get_next_available_stream_id()
        fut = asyncio.get_running_loop().create_future()
        self._waiters[sid] = fut
        hdrs = [(b":method", b"POST"), (b":scheme", b"https"), (b":authority", authority.encode()),
                (b":path", path.encode())]
        hdrs += [(k.lower().encode(), str(v).encode()) for k, v in headers.items()]
        self._http.send_headers(sid, hdrs)
        self._http.send_data(sid, body, end_stream=True)
        self.transmit()
        raw_hdrs, data = await fut
        d = {k.decode("latin-1"): v.decode("latin-1") for k, v in raw_hdrs}
        return int(d.get(":status", "0")), d, bytes(data)

    async def request_stream(
        self,
        path: str,
        chunks: Iterable[bytes],
        headers: dict,
        authority: str,
        total_hint: int = 0,
        progress: Optional[Callable[[int, int], None]] = None,
    ) -> tuple[int, dict, bytes, int]:
        """Stream an upload over HTTP/3 DATA frames with flow-control pacing."""
        sid = self._quic.get_next_available_stream_id()
        fut = asyncio.get_running_loop().create_future()
        self._waiters[sid] = fut
        hdrs = [(b":method", b"POST"), (b":scheme", b"https"), (b":authority", authority.encode()),
                (b":path", path.encode())]
        hdrs += [(k.lower().encode(), str(v).encode()) for k, v in headers.items()
                 if k.lower() not in ("connection", "transfer-encoding")]
        self._http.send_headers(sid, hdrs)
        self.transmit()
        sent = 0
        for frame in chunks:
            if self._h3_closed or fut.done():
                break
            for off in range(0, len(frame), 0x10000):
                if self._h3_closed or fut.done():
                    break
                part = frame[off : off + 0x10000]
                # Pace stream buffer so we don't queue gigabytes ahead of QUIC flow control.
                stream = self._quic._streams.get(sid)  # type: ignore[attr-defined]
                while stream is not None and len(stream.sender._buffer) > QUIC_MAX_STREAM_DATA:  # type: ignore[attr-defined]
                    if self._h3_closed or fut.done():
                        break
                    self.transmit()
                    await asyncio.sleep(0.005)
                self._http.send_data(sid, part, end_stream=False)
                self.transmit()
                sent += len(part)
                if progress is not None:
                    progress(sent, max(total_hint, sent))
                await asyncio.sleep(0)
        if not self._h3_closed:
            self._http.send_data(sid, b"", end_stream=True)
            self.transmit()
        raw_hdrs, data = await fut
        d = {k.decode("latin-1"): v.decode("latin-1") for k, v in raw_hdrs}
        return int(d.get(":status", "0")), d, bytes(data), sent


def quic_post_sync(ipv6: str, ifname: str, port: int, requests: list[tuple[str, bytes, dict]],
                   timeout: float = 30.0,
                   on_response: Optional[Callable[[str, int, dict, bytes], bool]] = None) -> list:
    """Send POSTs over one HTTP/3 connection; on_response returning False stops the sequence."""
    if not HAVE_AIOQUIC:
        raise RuntimeError("aioquic is not installed")
    host = f"{ipv6}%{ifname}" if ipv6.startswith("fe80") else ipv6

    async def run() -> list:
        config = _make_config(is_client=True)
        out = []
        async with _quic_connect(host, port, configuration=config, create_protocol=_H3Client,
                                 wait_connected=True) as client:
            for path, body, headers in requests:
                status, hdrs, data = await asyncio.wait_for(
                    client.request(path, body, headers, authority=f"[{ipv6}]:{port}"), timeout)
                LOG.info("HTTP/3 %s: %d, %d bytes, headers %s", path, status, len(data),
                         {k: v for k, v in hdrs.items() if not k.startswith(":")})
                out.append((path, status, hdrs, data))
                if on_response is not None and not on_response(path, status, hdrs, data):
                    break
        return out

    return asyncio.run(run())


class H3Session:
    """One HTTP/3 connection kept open on its own loop thread, usable from synchronous code."""

    def __init__(self, ipv6: str, ifname: str, port: int, connect_timeout: float = 10.0) -> None:
        if not HAVE_AIOQUIC:
            raise RuntimeError("aioquic is not installed")
        self.ipv6, self.port = ipv6, port
        self.host = f"{ipv6}%{ifname}" if ipv6.startswith("fe80") else ipv6
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, name="awdl-h3-client",
                                        daemon=True)
        self._thread.start()
        self._client: Optional[_H3Client] = None
        self._cm = None
        try:
            self._call(self._open(), connect_timeout)
        except BaseException:
            self.close()
            raise

    def _call(self, coro, timeout: float):
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(timeout)

    async def _open(self) -> None:
        config = _make_config(is_client=True)
        self._cm = _quic_connect(self.host, self.port, configuration=config,
                                 create_protocol=_H3Client, wait_connected=True)
        LOG.info("HTTP/3 connecting to [%s]:%d", self.ipv6, self.port)
        try:
            self._client = await self._cm.__aenter__()
        except BaseException as exc:
            LOG.warning("HTTP/3 connect to [%s]:%d failed: %r", self.ipv6, self.port, exc)
            raise
        LOG.info("HTTP/3 connected to [%s]:%d", self.ipv6, self.port)

    def post(self, path: str, body: bytes, headers: dict, timeout: float) -> tuple[int, dict, bytes]:
        assert self._client is not None
        status, hdrs, data = self._call(
            self._client.request(path, body, headers, authority=f"[{self.ipv6}]:{self.port}"), timeout)
        LOG.info("HTTP/3 %s: %d, %d bytes, headers %s, first bytes %s", path, status, len(data),
                 {k: v for k, v in hdrs.items() if not k.startswith(":")}, data[:48].hex())
        return status, hdrs, data

    def post_stream(
        self,
        path: str,
        chunks: Iterable[bytes],
        headers: dict,
        timeout: float,
        total_hint: int = 0,
        progress: Optional[Callable[[int, int], None]] = None,
    ) -> tuple[int, dict, bytes, int]:
        assert self._client is not None
        status, hdrs, data, sent = self._call(
            self._client.request_stream(
                path, chunks, headers, authority=f"[{self.ipv6}]:{self.port}",
                total_hint=total_hint, progress=progress,
            ),
            timeout,
        )
        LOG.info("HTTP/3 %s (stream, %d bytes): %d, %d bytes reply", path, sent, status, len(data))
        return status, hdrs, data, sent

    async def _close_cm(self) -> None:
        if self._cm is not None:
            await self._cm.__aexit__(None, None, None)
            await asyncio.sleep(0.01)

    def close(self) -> None:
        if self._cm is not None:
            try:
                self._call(self._close_cm(), 5.0)
            except Exception as exc:
                LOG.debug("HTTP/3 close: %s", exc)
            self._cm = None
        if self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread.is_alive():
            self._thread.join(timeout=3.0)
        if not self._thread.is_alive() and not self._loop.is_closed():
            self._loop.close()


def make_quic_client(base_cls, ifname: str):
    """A ShareClient subclass whose requests go over HTTP/3 instead of HTTPS."""

    class QuicShareClient(base_cls):
        def _session(self) -> H3Session:
            sess = getattr(self, "_h3", None)
            if sess is None:
                sess = H3Session(self.ipv6, ifname, self.port, connect_timeout=min(self.timeout, 10.0))
                self._h3 = sess
            return sess

        def close(self) -> None:
            sess = getattr(self, "_h3", None)
            if sess is not None:
                sess.close()
                self._h3 = None

        def _post(self, path: str, body: bytes, content_type: str,
                  timeout: Optional[float] = None) -> tuple[int, bytes]:
            status, _h, data = self._session().post(path, body, {
                "content-type": content_type, "user-agent": "AirDrop/1.0"}, timeout or self.timeout)
            return status, data

        def _post_chunked_stream(
            self,
            path: str,
            chunks: Iterable[bytes],
            headers: dict,
            timeout: float,
            total_hint: int = 0,
            progress: Optional[Callable[[int, int], None]] = None,
        ) -> tuple[int, int]:
            hdrs = {k: v for k, v in headers.items() if k.lower() != "connection"}
            status, _h, _d, sent = self._session().post_stream(
                path, chunks, hdrs, timeout, total_hint=total_hint, progress=progress
            )
            return status, sent

        def _post_chunked(self, path: str, body: bytes, headers: dict, timeout: float,
                          progress: Optional[Callable[[int, int], None]] = None) -> int:
            status, _sent = self._post_chunked_stream(
                path, [body], headers, timeout, total_hint=len(body), progress=progress
            )
            return status

    return QuicShareClient
