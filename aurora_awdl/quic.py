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
from concurrent.futures import CancelledError as FutureCancelled, ThreadPoolExecutor
import errno
import json
import logging
from pathlib import Path
import plistlib
import secrets
import sys
import threading
import time
from typing import Callable, Iterable, Iterator, Optional

from .sockopts import grow_buffer
from .upload import IncomingUpload, UploadCancelled, UploadGrants

LOG = logging.getLogger(__name__)

ASQUIC_SERVICE = "_asquic._udp.local."

# QUIC transport parameters tuned for peer-to-peer AWDL transfers.
QUIC_IDLE_TIMEOUT = 300.0
QUIC_MAX_DATA = 32 * 1024 * 1024
QUIC_MAX_STREAM_DATA = 16 * 1024 * 1024
QUIC_MAX_DATAGRAM_FRAME = 65536
# UDP payload: what fits awdl0's 1484-byte MTU after the IPv6 and UDP headers. Every packet costs
# the same Python time whatever its size.
QUIC_DATAGRAM_SIZE = 1484 - 40 - 8
QUIC_BATCH = 64
# A send holds this much ready for the connection, not the whole file
QUIC_SEND_AHEAD = 4 * 1024 * 1024
# No acknowledgement for this long: the peer is gone
QUIC_STALL_TIMEOUT = 60.0
QUIC_CONGESTION_CONTROL = "cubic"
# Requests other than uploads are kept in memory: this much for all of one connection
_META_BODY_LIMIT = 16 * 1024 * 1024
# As many connections as the HTTPS server takes, in all and from one address
QUIC_MAX_CONNECTIONS = 64
QUIC_MAX_PER_PEER = 12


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
    from aioquic.asyncio.server import QuicServer
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived, H3Event, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import (
        ConnectionTerminated,
        HandshakeCompleted,
        ProtocolNegotiated,
        QuicEvent,
        StreamReset,
    )
    HAVE_AIOQUIC = True
except ImportError:  # pragma: no cover - depends on the system
    HAVE_AIOQUIC = False
    QuicConnectionProtocol = QuicServer = object  # type: ignore[assignment,misc]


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
        max_datagram_size=QUIC_DATAGRAM_SIZE,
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
        self.body = bytearray()
        self.started = time.monotonic()
        self.is_upload = False
        self.upload: Optional[IncomingUpload] = None
        self.gone = False  # the sender reset the stream or the connection closed

    @property
    def hdrs(self) -> _Headers:
        return _Headers((k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in self.headers)


def _big_buffers(transport) -> None:
    """The socket has to hold what arrives while this process is busy with the last batch; the
    default (208 KiB) overflows within a few milliseconds, and each overflow looks like loss."""
    sock = transport.get_extra_info("socket")
    grow_buffer(sock, receive=True)
    grow_buffer(sock, receive=False)


def _more_datagrams(transport, limit: int = QUIC_BATCH) -> Iterator[tuple[bytes, tuple]]:
    """What else is waiting in a datagram transport's socket. asyncio itself reads one datagram per
    turn of its loop."""
    sock = getattr(transport, "_sock", None)  # not public; without it there is just no batching
    if sock is None or transport.is_closing():
        return
    for _ in range(limit):
        try:
            yield sock.recvfrom(65536)
        except OSError:  # nothing more, or an error the transport will see itself
            return


class _BatchedProtocol(QuicConnectionProtocol):  # type: ignore[misc,valid-type]
    """aioquic's connection protocol, answering a burst of datagrams once instead of each one.

    Building a flight after every packet (an ACK each time, or a look at everything unsent) was
    most of the work of a transfer."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._flush_pending = False

    def receive(self, data: bytes, addr) -> None:
        self._quic.receive_datagram(data, addr, now=self._loop.time())
        self._process_events()
        if not self._flush_pending:
            self._flush_pending = True
            self._loop.call_soon(self._flush)

    def datagram_received(self, data: bytes, addr) -> None:
        self.receive(data, addr)

    def _flush(self) -> None:
        self._flush_pending = False
        self.transmit()


class _ShareH3Server(_BatchedProtocol):  # type: ignore[misc,valid-type]
    ctx = None  # set on a subclass: the receiver context (see share_response)
    log_dir: Optional[Path] = None
    ask_pool: Optional[ThreadPoolExecutor] = None

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._http: Optional["H3Connection"] = None
        self._requests: dict[int, _Request] = {}
        self._asking: dict[int, _Request] = {}  # stream -> a request share_response is answering
        self._done_streams: set[int] = set()
        self._tasks: set[asyncio.Task] = set()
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
        elif isinstance(event, StreamReset):
            req = self._requests.get(event.stream_id) or self._asking.get(event.stream_id)
            if req is not None:
                req.gone = True
                if req.upload is not None:
                    self._drop_upload(event.stream_id, req, ConnectionError("the sender stopped it"))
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

    def _begin_upload(self, stream_id: int, req: _Request, hdrs: _Headers) -> None:
        """Headers of a POST /Upload: its body goes to disk as it comes, if the sender may upload."""
        peer = self._peer_addr()
        grant = self.ctx.uploads.take(peer)
        if grant is None:
            LOG.warning("HTTP/3 upload from %s refused: it has no accepted request", peer)
            self._close_request(stream_id)
            self._send_reply(stream_id, "/Upload", 401, None)
            return
        loop = asyncio.get_running_loop()

        def _reset_on_loop() -> None:
            if stream_id not in self._requests:
                return
            self._drop_upload(stream_id, req, UploadCancelled())
            try:
                self._quic.stop_stream(stream_id, 0x010c)  # H3_REQUEST_CANCELLED
                self._quic.reset_stream(stream_id, 0x010c)
                self.transmit()
            except Exception as exc:
                LOG.debug("HTTP/3 stream reset: %s", exc)

        def _cancel() -> None:  # from any thread
            try:
                loop.call_soon_threadsafe(_reset_on_loop)
            except RuntimeError:  # the loop is closed: nothing left to cancel
                pass

        try:
            req.upload = IncomingUpload(self.ctx, peer, hdrs, cancel=_cancel, id_prefix="h3-", grant=grant,
                                        sample_bytes=65536 if self.log_dir is not None else 32)
        except OSError as exc:
            LOG.warning("HTTP/3 upload from %s: no place for it: %s", peer, exc)
            self.ctx.uploads.put_back(peer, grant)
            self._close_request(stream_id)
            self._send_reply(stream_id, "/Upload", 507, None)

    def _h3_event(self, event: "H3Event") -> None:
        if not isinstance(event, (HeadersReceived, DataReceived)):
            return
        stream_id = event.stream_id
        if stream_id in self._done_streams:
            return
        req = self._requests.setdefault(stream_id, _Request())
        if isinstance(event, HeadersReceived):
            req.headers.extend(event.headers)
            hdrs = req.hdrs
            if (hdrs.get(":method") == "POST" and hdrs.get(":path") == "/Upload"
                    and self.ctx is not None and req.upload is None):
                req.is_upload = True  # begins with its first byte: an empty one is none, as over HTTPS
        elif req.is_upload:
            if req.upload is None and event.data:
                self._begin_upload(stream_id, req, req.hdrs)
                if req.upload is None:
                    return
            try:
                if req.upload is not None and req.upload.feed(event.data):
                    self._complete_upload(stream_id, req, "its end" if event.stream_ended
                                          else "the complete archive")
                    return
            except Exception as exc:
                self._fail_upload(stream_id, req, exc)
                return
        elif sum(len(r.body) for r in self._requests.values()) + len(event.data) <= _META_BODY_LIMIT:
            req.body += event.data
        else:
            self._close_request(stream_id)
            self._send_reply(stream_id, req.hdrs.get(":path", "?"), 413, None)
            return
        if event.stream_ended:
            self._finish_stream(stream_id, req)

    def _close_request(self, stream_id: int) -> None:
        self._done_streams.add(stream_id)
        self._requests.pop(stream_id, None)

    def _complete_upload(self, stream_id: int, req: _Request, how: str) -> None:
        self._close_request(stream_id)
        self._keep(stream_id, req.hdrs, bytes(req.upload.sample), body_len_override=req.upload.wire_bytes)
        self._send_reply(stream_id, "/Upload", 200, None)
        req.upload.deliver(how)

    def _fail_upload(self, stream_id: int, req: _Request, exc: Exception) -> None:
        self._drop_upload(stream_id, req, exc)
        self._send_reply(stream_id, "/Upload",
                         507 if getattr(exc, "errno", None) == errno.ENOSPC else 400, None)

    def _drop_upload(self, stream_id: int, req: _Request, exc: BaseException) -> None:
        self._close_request(stream_id)
        self._keep(stream_id, req.hdrs, bytes(req.upload.sample), partial=True,
                   body_len_override=req.upload.wire_bytes)
        req.upload.failed(exc)

    def keep_partial(self, why: str) -> None:
        """Requests whose stream never ended: kept too (a sender may hold back the end, as over TCP)."""
        for sid, req in list(self._requests.items()):
            hdrs = req.hdrs
            LOG.info("HTTP/3 %s %s from %s: stream not ended when %s, after %.1f s", hdrs.get(":method", "?"),
                     hdrs.get(":path", "?"), self._peer_addr(), why, time.monotonic() - req.started)
            req.gone = True
            if req.upload is not None:
                self._drop_upload(sid, req, ConnectionError(why))
            else:
                self._keep(sid, hdrs, bytes(req.body), partial=True)
        self._requests.clear()
        for req in self._asking.values():
            req.gone = True

    def _finish_stream(self, stream_id: int, req: _Request) -> None:
        """The request is all here."""
        if req.is_upload and req.upload is None:
            LOG.info("HTTP/3 upload: 0 bytes (no body) from %s", self._peer_addr())
            self._close_request(stream_id)
            self._send_reply(stream_id, "/Upload", 200, None)
            return
        if req.upload is not None:
            try:
                req.upload.finish()  # raises unless the archive is whole
            except Exception as exc:
                self._fail_upload(stream_id, req, exc)
                return
            self._complete_upload(stream_id, req, "its end")
            return
        self._close_request(stream_id)
        hdrs = req.hdrs
        method, path = hdrs.get(":method", "?"), hdrs.get(":path", "?")
        body = bytes(req.body)
        LOG.info("HTTP/3 %s %s from %s: %d bytes, headers %s", method, path, self._peer_addr(),
                 len(body), {k: v for k, v in hdrs.items() if not k.startswith(":")})
        self._keep(stream_id, hdrs, body)
        if method != "POST" or self.ctx is None:
            self._send_reply(stream_id, path, 404, None)
            return
        # Off the event loop: /Ask blocks until the user answers, and meanwhile QUIC's ACKs and the
        # other peers must go on.
        self._asking[stream_id] = req
        task = asyncio.get_running_loop().create_task(self._dispatch_post(stream_id, req, path, hdrs, body))
        self._tasks.add(task)  # the loop itself keeps only a weak reference
        task.add_done_callback(self._tasks.discard)

    async def _dispatch_post(self, stream_id: int, req: _Request, path: str, hdrs: _Headers,
                             body: bytes) -> None:
        from .http_proto import share_response
        try:
            status, payload = await asyncio.get_running_loop().run_in_executor(
                self.ask_pool, lambda: share_response(self.ctx, path, hdrs, body, self._peer_addr(),
                                                      gone=lambda: req.gone))
        except Exception as exc:
            LOG.warning("HTTP/3 %s failed: %s", path, exc)
            status, payload = 500, None
        self._asking.pop(stream_id, None)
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


class _NoRoom(Exception):
    pass


class _BatchedServer(QuicServer):  # type: ignore[misc,valid-type]
    """aioquic's server, reading all the datagrams that are waiting in one go, and with an end to the
    connections it takes."""

    def __init__(self, *, create_protocol, **kwargs) -> None:
        self._sender = "?"

        def create(*args, **kw):
            self._check_room()
            return create_protocol(*args, **kw)

        super().__init__(create_protocol=create, **kwargs)

    def _check_room(self) -> None:
        """Before a new connection: _NoRoom if its sender, or everybody, has enough of them."""
        open_now = set(self._protocols.values())
        mine = sum(p._peer_addr() == self._sender for p in open_now)
        if mine >= QUIC_MAX_PER_PEER or len(open_now) >= QUIC_MAX_CONNECTIONS:
            raise _NoRoom(f"{mine} open from it, {len(open_now)} in all")

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        _big_buffers(transport)

    def datagram_received(self, data, addr) -> None:
        self._take(data, addr)
        for more, src in _more_datagrams(self._transport):
            self._take(more, src)

    def _take(self, data, addr) -> None:
        self._sender = str(addr[0])
        try:
            super().datagram_received(data, addr)
        except _NoRoom as exc:
            LOG.debug("Refused a QUIC connection from %s: %s", addr[0], exc)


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
        if getattr(ctx, "uploads", None) is None:  # normally the HTTPS server's: see UploadGrants
            ctx.uploads = UploadGrants()
        self.actual_port = port
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._ready = threading.Event()
        self._server = None
        self._error: Optional[BaseException] = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="awdl-h3", daemon=True)
        self._thread.start()
        if not self._ready.wait(10) and self._error is None:
            self._error = TimeoutError("not listening after 10 s")
        if self._error is not None:
            self.stop()
            raise RuntimeError(f"HTTP/3 server did not start: {self._error}")

    def _run(self) -> None:
        # One thread per request waiting for the user, so that a few held /Asks cannot keep the
        # next peer's /Discover waiting
        pool = ThreadPoolExecutor(max_workers=32, thread_name_prefix="awdl-h3-ask")
        loop = asyncio.new_event_loop()
        self._loop = loop
        try:
            asyncio.set_event_loop(loop)
            loop.run_until_complete(self._listen(pool))
        except BaseException as exc:  # noqa: BLE001 - reported to start()
            LOG.warning("HTTP/3 server on [%s]:%d did not start: %r", self.bind, self.port, exc)
            self._error = exc
        else:
            LOG.info("HTTP/3 listening on [%s]:%d (UDP)", self.bind, self.actual_port)
            self._ready.set()
            loop.run_forever()
            for proto_obj in set(self._server._protocols.values()):
                proto_obj.keep_partial("the receiver stopped")
            self._server.close()
            loop.run_until_complete(asyncio.sleep(0.05))  # let the transport close
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
            loop.close()
            self._ready.set()

    async def _listen(self, pool: ThreadPoolExecutor) -> None:
        proto = type("_Bound", (_ShareH3Server,),
                     {"ctx": self.ctx, "log_dir": self.log_dir, "ask_pool": pool})
        config = _make_config(is_client=False, cert_path=self.cert_path, key_path=self.key_path)
        if self.log_dir is not None:  # frames per connection (no payloads): close reasons, stream ends
            from aioquic.quic.logger import QuicFileLogger
            qlog = self.log_dir / "qlog"
            qlog.mkdir(parents=True, exist_ok=True)
            config.quic_logger = QuicFileLogger(str(qlog))
        deadline = time.monotonic() + 5.0
        while True:  # a link-local address is not bindable until duplicate address detection ends
            try:
                transport, self._server = await asyncio.get_running_loop().create_datagram_endpoint(
                    lambda: _BatchedServer(configuration=config, create_protocol=proto),
                    local_addr=(self.bind, self.port))
                break
            except OSError as exc:
                if exc.errno != errno.EADDRNOTAVAIL or time.monotonic() > deadline:
                    raise
                LOG.info("HTTP/3: [%s] not usable yet (tentative?), again in 0.5 s", self.bind)
                await asyncio.sleep(0.5)
        self.actual_port = transport.get_extra_info("socket").getsockname()[1]

    def stop(self) -> None:
        if self._loop is not None:
            try:
                self._loop.call_soon_threadsafe(self._loop.stop)
            except RuntimeError:  # it never started, or stopped by itself
                pass
        if self._thread is not None:
            self._thread.join(timeout=3.0)


class _H3Client(_BatchedProtocol):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._http = H3Connection(self._quic)
        self._waiters: dict[int, asyncio.Future] = {}
        self._resp: dict[int, tuple[list, bytearray]] = {}
        self._h3_closed = False
        self._close_code: Optional[int] = None
        self._close_reason: str = ""
        self._room = asyncio.Event()  # something was acknowledged, or the connection closed

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        _big_buffers(transport)

    def datagram_received(self, data, addr) -> None:
        self.receive(data, addr)
        for more, src in _more_datagrams(self._transport):
            self.receive(more, src)
        self._room.set()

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
            self._room.set()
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

    async def request_stream(self, path: str, chunks: Iterable[bytes], headers: dict, authority: str,
                             timeout: float) -> tuple[int, dict, bytes, int]:
        """Stream an upload over HTTP/3 DATA frames, no faster than the connection takes it.

        A long upload is fine as long as it moves: QUIC_STALL_TIMEOUT bounds a stall, timeout the
        wait for the answer after the last byte."""
        if self._h3_closed:
            raise ConnectionError(f"QUIC already closed (0x{self._close_code or 0:x}): {self._close_reason!r}")
        sid = self._quic.get_next_available_stream_id()
        fut = asyncio.get_running_loop().create_future()
        self._waiters[sid] = fut
        hdrs = [(b":method", b"POST"), (b":scheme", b"https"), (b":authority", authority.encode()),
                (b":path", path.encode())]
        hdrs += [(k.lower().encode(), str(v).encode()) for k, v in headers.items()
                 if k.lower() not in ("connection", "transfer-encoding")]
        self._http.send_headers(sid, hdrs)
        self.transmit()
        sender = self._quic._streams[sid].sender  # type: ignore[attr-defined]
        sent = 0
        for frame in chunks:
            await self._wait_room(sender, QUIC_SEND_AHEAD, fut)
            if self._h3_closed or fut.done():  # refused, or the connection is gone
                break
            self._http.send_data(sid, frame, end_stream=False)
            self.transmit()
            sent += len(frame)
        else:
            self._http.send_data(sid, b"", end_stream=True)
            self.transmit()
            await self._wait_room(sender, 0, fut)
        raw_hdrs, data = await asyncio.wait_for(fut, timeout)
        d = {k.decode("latin-1"): v.decode("latin-1") for k, v in raw_hdrs}
        return int(d.get(":status", "0")), d, bytes(data), sent

    async def _wait_room(self, sender, limit: int, fut: asyncio.Future) -> None:
        """Until at most limit bytes of the stream are unacknowledged, or the request is over."""
        while len(sender._buffer) > limit and not self._h3_closed and not fut.done():
            before = sender._buffer_start
            self._room.clear()
            try:
                await asyncio.wait_for(self._room.wait(), QUIC_STALL_TIMEOUT)
            except TimeoutError:
                if sender._buffer_start == before:
                    raise TimeoutError(f"no answer from the other device for {QUIC_STALL_TIMEOUT:.0f} s") from None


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

    def __init__(self, ipv6: str, ifname: str, port: int, connect_timeout: float = 10.0,
                 on_session: Optional[Callable[["H3Session"], None]] = None) -> None:
        """on_session(self) comes before connecting, so another thread can abort() that too."""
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
        self._lock = threading.Lock()
        self._running = None
        self._aborted = False
        if on_session is not None:
            on_session(self)
        try:
            self._call(self._open(), connect_timeout)
        except BaseException:
            self.close()
            raise

    def _call(self, coro, timeout: Optional[float], closing: bool = False):
        """Run coro on the loop thread and wait. timeout None: the coroutine watches itself."""
        with self._lock:
            if self._aborted and not closing:
                coro.close()
                raise ConnectionAbortedError("cancelled")
            fut = self._running = asyncio.run_coroutine_threadsafe(coro, self._loop)
        try:
            return fut.result(timeout)
        except FutureCancelled:
            raise ConnectionAbortedError("cancelled") from None
        except TimeoutError:
            fut.cancel()
            raise

    def abort(self) -> None:
        """From another thread: end the call in progress and allow no further one."""
        with self._lock:
            self._aborted = True
            fut = self._running
        if fut is not None:
            fut.cancel()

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

    def post_stream(self, path: str, chunks: Iterable[bytes], headers: dict,
                    timeout: float) -> tuple[int, dict, bytes, int]:
        assert self._client is not None
        status, hdrs, data, sent = self._call(
            self._client.request_stream(path, chunks, headers, f"[{self.ipv6}]:{self.port}", timeout), None)
        LOG.info("HTTP/3 %s (stream, %d bytes): %d, %d bytes reply", path, sent, status, len(data))
        return status, hdrs, data, sent

    async def _close_cm(self) -> None:
        if self._cm is not None:
            await self._cm.__aexit__(None, None, None)
            await asyncio.sleep(0.01)

    def close(self) -> None:
        if self._cm is not None:
            try:
                self._call(self._close_cm(), 5.0, closing=True)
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
        _h3: Optional[H3Session] = None

        def _session(self) -> H3Session:
            if self._aborted:
                raise ConnectionAbortedError("cancelled")
            if self._h3 is None:
                H3Session(self.ipv6, ifname, self.port, connect_timeout=min(self.timeout, 10.0),
                          on_session=lambda sess: setattr(self, "_h3", sess))
            return self._h3

        def close(self) -> None:
            sess, self._h3 = self._h3, None
            if sess is not None:
                sess.close()

        def abort(self) -> None:
            self._aborted = True
            sess = self._h3
            if sess is not None:
                sess.abort()

        def _post(self, path: str, body: bytes, content_type: str,
                  timeout: Optional[float] = None) -> tuple[int, bytes]:
            status, _h, data = self._session().post(path, body, {
                "content-type": content_type, "user-agent": "AirDrop/1.0"}, timeout or self.timeout)
            return status, data

        def _post_chunked_stream(self, path: str, chunks: Iterable[bytes], headers: dict,
                                 timeout: float) -> tuple[int, int]:
            status, _h, _d, sent = self._session().post_stream(path, chunks, headers, timeout)
            return status, sent

    return QuicShareClient
