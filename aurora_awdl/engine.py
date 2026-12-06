# SPDX-License-Identifier: GPL-2.0-only
"""The AWDL engine behind the desktop service: one object that owns the AWDL interface.

It does what the `receive`, `discover` and `send` commands do, but long-running and driven by
calls instead of flags, so a front-end can:

- turn AWDL on and off (the AWDL interface goes up and down with it);
- open a receiving window ("Everyone for 10 minutes") that closes by itself;
- hold an incoming request until someone accepts or declines it (or it times out);
- browse for nearby devices, with the names and models their /Discover replies give;
- send files to one of them, with progress, and cancel a send.

Everything it learns goes out through one callback, emit(kind, payload), from worker threads.
Kinds: "state", "peers", "offer", "offer-closed", "transfer". The payloads are plain dicts
(see the _*_dict helpers); the D-Bus service turns them into signals.

The engine runs as root: the interface, its IPv6 neighbours, the driver's debugfs files and
BlueZ's management socket need it. Received files land in a private staging directory and are
handed to deliver(paths, transfer) to be moved where their owner wants them; the service does
that as the desktop user, never as root.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import hashlib
import itertools
import logging
from pathlib import Path
import socket
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Callable, Optional, Sequence
import uuid

from . import awdl as _awdl
from .archive import total_paths_size
from .ble import BlueZAdvertiser, BlueZWakeListener, build_wake_payload
from .continuity import build_webloc_bytes, extract_handoff_items, parse_webloc_bytes
from .http_proto import ShareClient, ShareServer, IncomingOffer
from .mdns import ASQUIC_SERVICE, DEFAULT_SHARE_FLAGS, SharePeer, LinkLocalMdns
from .names import clean_display_name, dns_label
from .quic import ShareQuicServer, make_quic_client, quic_available
from .trust import RECEIVE_MODES, TrustStore

LOG = logging.getLogger("aurora-awdl.engine")

# How long an incoming request waits for an answer. A Mac shows "Waiting" until we answer, an
# iPhone gives up after about two minutes.
ASK_TIMEOUT = 110.0
# A device not heard from for this long leaves the list.
PEER_TTL = 25.0
# The receiving window the front-ends offer ("Everyone for 10 minutes", as on an iPhone).
DEFAULT_WINDOW = 600

Emit = Callable[[str, dict], None]
Deliver = Callable[[list[Path], "Transfer"], list[Path]]


def device_kind(model: str, name: str) -> str:
    """phone, tablet, laptop, desktop or computer, from a /Discover model or computer name."""
    text = f"{model} {name}".lower()
    if "iphone" in text:
        return "phone"
    if "ipad" in text:
        return "tablet"
    if "macbook" in text:
        return "laptop"
    if any(k in text for k in ("imac", "macmini", "mac mini", "macstudio", "mac studio", "macpro", "mac pro")):
        return "desktop"
    if "watch" in text or "vision" in text:
        return "other"
    return "computer"


@dataclass
class Peer:
    """A nearby device that offers AWDL."""

    id: str
    ipv6: str
    port: int
    host: str
    flags: int = 0
    name: str = ""
    model: str = ""
    takes_files: bool = True
    resolved: bool = False
    quic_port: int = 0
    quic_unpaired_until: float = 0.0
    resolve_fails: int = 0
    next_resolve_at: float = 0.0
    last_seen: float = field(default_factory=time.monotonic)

    @property
    def kind(self) -> str:
        return device_kind(self.model, self.name)

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name or self.host.split(".")[0] or "Apple device",
            "model": self.model,
            "kind": self.kind,
            "resolved": self.resolved,
            "takes_files": self.takes_files,
            "quic": bool(self.quic_port),
        }


@dataclass
class Offer:
    """An incoming /Ask, held until accepted, declined or timed out."""

    id: str
    sender: str
    model: str
    files: list[dict]
    remote: str
    items: list[dict] = field(default_factory=list)
    icon: bytes = b""
    total_bytes: int = 0
    sender_id: str = ""
    trusted: bool = False
    deadline: float = 0.0
    decision: Optional[bool] = None
    trust_on_accept: bool = False
    done: threading.Event = field(default_factory=threading.Event)

    def as_dict(self) -> dict:
        files_out = [{"name": str(f.get("FileName", "")), "type": str(f.get("FileType", "")),
                      "is_dir": bool(f.get("FileIsDirectory", False))} for f in self.files]
        if not files_out and self.items:
            for item in self.items:
                label = (str(item.get("URL") or item.get("String") or item.get("Title") or "Link")
                         if isinstance(item, dict) else str(item))
                files_out.append({"name": label[:120], "type": "public.url", "is_dir": False})
        return {
            "id": self.id,
            "sender": self.sender,
            "model": self.model,
            "sender_id": self.sender_id,
            "trusted": self.trusted,
            "kind": device_kind(self.model, self.sender),
            "files": files_out,
            "icon": self.icon,
            "total": self.total_bytes,
            "expires_in": max(0, int(self.deadline - time.monotonic())),
        }


@dataclass
class Transfer:
    """One transfer, in either direction."""

    id: str
    direction: str  # "in" or "out"
    peer: str
    files: list[str]
    state: str = "waiting"  # waiting, sending, receiving, done, declined, failed, cancelled
    done_bytes: int = 0
    total_bytes: int = 0
    error: str = ""
    paths: list[str] = field(default_factory=list)
    remote: str = ""
    transport: str = "https"
    client: Optional[ShareClient] = None
    cancel_fn: Optional[Callable[[], None]] = None
    cancelled: bool = False
    trusted: bool = False

    def as_dict(self) -> dict:
        return {
            "id": self.id, "direction": self.direction, "peer": self.peer, "files": self.files,
            "state": self.state, "done": self.done_bytes, "total": self.total_bytes,
            "error": self.error, "paths": self.paths, "transport": self.transport,
            "trusted": self.trusted,
        }


class Engine:
    """See the module docstring."""

    def __init__(
        self,
        emit: Emit,
        ifname: str = "awdl0",
        computer_name: Optional[str] = None,
        model: str = "MacBookAir",
        port: int = 8770,
        hci: int = 0,
        ble: bool = True,
        quiet_start: float = 20.0,
        flags: int = DEFAULT_SHARE_FLAGS,
        deliver: Optional[Deliver] = None,
        staging_dir: Optional[Path] = None,
        cert_dir: Optional[Path] = None,
        ask_timeout: float = ASK_TIMEOUT,
        neighbors: bool = True,
        quic: bool = True,
        quic_port: int = 0,
        trust_path: Optional[Path] = None,
        on_items: Optional[Callable[[list[dict], str], None]] = None,
    ) -> None:
        self._emit = emit
        self.ifname = ifname
        try:
            self.computer_name = clean_display_name(computer_name or socket.gethostname())
        except ValueError:
            self.computer_name = "Linux"
        self.model = model
        self.port = port
        self.hci = hci
        self.use_ble = ble
        self.use_quic = quic
        self.quic_port = quic_port
        self.trust = TrustStore(trust_path)
        self.on_items = on_items
        self.quiet_seconds = quiet_start
        self.flags = flags
        self.deliver = deliver
        self.ask_timeout = ask_timeout
        # neighbors=False (tests over a plain veth): no permanent neighbour entries
        self.neighbors = neighbors
        self._tmp: Optional[tempfile.TemporaryDirectory] = None
        if staging_dir is None:
            self._tmp = tempfile.TemporaryDirectory(prefix="aurora-awdl-in-")
            staging_dir = Path(self._tmp.name)
        self.staging_dir = Path(staging_dir)
        self.staging_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.cert_dir = cert_dir
        self.host_label = dns_label(self.computer_name)
        self.instance_id = hashlib.sha256(
            f"aurora-awdl\0{_boot_id()}\0{self.host_label}".encode()).hexdigest()[:12]
        self.quic_instance = str(uuid.uuid5(
            uuid.NAMESPACE_DNS, f"aurora-awdl-quic.{_boot_id()}.{self.host_label}")).upper()

        self._lock = threading.RLock()
        self._ids = itertools.count(1)
        self.enabled = False
        self.starting = False
        self.status = "off"  # off, starting, on, unavailable, error
        self.status_detail = ""
        self.receive_until: Optional[float] = None  # monotonic; None: not receiving; 0: no end
        self.receive_mode = "off"  # off | contacts | everyone
        # Discoverable until turned off: kept while AWDL is off, applied whenever it comes on
        self.discoverable = False
        self._info = None
        self._server: Optional[ShareServer] = None
        self._quic_server: Optional[ShareQuicServer] = None
        self._quic_ctx: Optional[SimpleNamespace] = None
        self._mdns: Optional[LinkLocalMdns] = None
        self._neigh_learner: Optional[_awdl.NeighborLearner] = None
        self._wake: Optional[BlueZWakeListener] = None
        self._adv: Optional[BlueZAdvertiser] = None
        self._svc_tlvs = b""
        self._session_watch: Optional[_awdl.SessionWatch] = None
        self._browsers = 0
        self._peers: dict[str, Peer] = {}
        self._resolving: set[str] = set()
        self._offers: dict[str, Offer] = {}
        self._transfers: dict[str, Transfer] = {}
        self._pending_in: dict[str, deque[str]] = {}  # norm_remote -> FIFO of accepted transfer IDs
        self._upload_map: dict[str, str] = {}  # upload_id -> transfer ID
        self._seeded: set[str] = set()
        self._neigh_seeded: set[str] = set()
        self._last_wake_announce = 0.0
        self._stop = threading.Event()
        self._loop_thread: Optional[threading.Thread] = None

    # ---------------------------------------------------------------- state

    def available(self) -> bool:
        return _awdl.get_interface_info(self.ifname) is not None

    def state(self) -> dict:
        with self._lock:
            until = self.receive_until
            if until is None:
                receiving, remaining = False, 0
            elif until == 0:
                receiving, remaining = True, -1
            else:
                receiving, remaining = True, max(0, int(until - time.monotonic()))
            return {
                "available": self.available(),
                "enabled": self.enabled,
                "status": self.status,
                "detail": self.status_detail,
                "receiving": receiving,
                "remaining": remaining,
                "discoverable": self.discoverable or receiving,
                "receive_mode": self.receive_mode if (self.discoverable or receiving) else "off",
                "trusted_count": len(self.trust.devices()),
                "name": self.computer_name,
                "interface": self.ifname,
                "browsing": self._browsers > 0,
                "quic_port": self._quic_server.actual_port if self._quic_server else 0,
            }

    def trusted_devices(self) -> list[dict]:
        return [d.as_dict() for d in self.trust.devices()]

    def trust_device(self, name: str, model: str = "", sender_id: str = "",
                     cert_sha256: str = "", auto_accept: bool = True) -> dict:
        dev = self.trust.trust(name=name, model=model, sender_id=sender_id,
                               cert_sha256=cert_sha256, auto_accept=auto_accept)
        self._emit("trusted", {"devices": self.trusted_devices()})
        self._send_state()
        return dev.as_dict()

    def untrust_device(self, device_id: str) -> bool:
        ok = self.trust.untrust(device_id)
        if ok:
            self._emit("trusted", {"devices": self.trusted_devices()})
            self._send_state()
        return ok

    def contacts(self) -> list[str]:
        return self.trust.contacts()

    def set_contacts(self, contacts: Sequence[str]) -> list[str]:
        updated = self.trust.set_contacts(contacts)
        with self._lock:
            if self.enabled and self._browsers > 0:
                self._stop_ble_advert_locked()
                self._start_ble_advert_locked()
        return updated

    def peers(self) -> list[dict]:
        with self._lock:
            return [p.as_dict() for p in sorted(self._peers.values(), key=lambda p: (p.name or p.host))]

    def offers(self) -> list[dict]:
        with self._lock:
            return [o.as_dict() for o in self._offers.values() if o.decision is None]

    def transfers(self) -> list[dict]:
        with self._lock:
            return [t.as_dict() for t in self._transfers.values()]

    def _send_state(self) -> None:
        self._emit("state", self.state())

    def _send_peers(self) -> None:
        self._emit("peers", {"peers": self.peers()})

    def _send_transfer(self, t: Transfer) -> None:
        self._emit("transfer", t.as_dict())

    # ------------------------------------------------------------ on / off

    def set_enabled(self, on: bool) -> None:
        """Turn AWDL on (the interface up, our receiver listening) or off. Returns at once."""
        stops = []
        with self._lock:
            if on == self.enabled or (on and self.starting):
                return
            if not on:
                stops = self._shutdown_locked()
                self.status, self.status_detail = "off", ""
        if not on:
            self._run_stops(stops)  # before returning, so turning on again finds the port free
            self._send_state()
            return
        with self._lock:
            if self.enabled or self.starting:  # another caller got here first
                return
            if not self.available():
                self.status = "unavailable"
                self.status_detail = f"No {self.ifname} interface: this Wi-Fi driver has no AWDL support"
                self._send_state()
                return
            self.starting = True
            self.status, self.status_detail = "starting", "Starting AWDL…"
            self._send_state()
        threading.Thread(target=self._start, name="awdl-start", daemon=True).start()

    def _start(self) -> None:
        try:
            # A session that starts with nothing in it is the one peers answer (see quiet_start)
            _awdl.quiet_start(self.ifname, self.quiet_seconds)
            info = _awdl.ensure_interface_up(self.ifname)
            if info is None:
                raise RuntimeError(f"{self.ifname} is not available")
            self.host_label = dns_label(self.computer_name)
            _awdl.set_awdl_arpa(self.host_label)
            server = ShareServer(
                bind_ipv6=info.ipv6_link_local, port=self.port, ifindex=info.ifindex,
                receive_dir=self.staging_dir, computer_name=self.computer_name,
                model_name=self.model, ask_callback=self._on_ask,
                on_peer_addr=self._on_peer_addr, cert_dir=self.cert_dir,
                on_received_upload=self._on_received_upload,
                on_upload_start=self._on_upload_start,
                on_upload_progress=self._on_upload_progress,
                on_upload_end=self._on_upload_end,
            )
            server.start()
            quic_server: Optional[ShareQuicServer] = None
            quic_ctx: Optional[SimpleNamespace] = None
            if self.use_quic and quic_available():
                quic_ctx = SimpleNamespace(
                    computer_name=self.computer_name, model_name=self.model,
                    receive_dir=self.staging_dir, ask_callback=self._on_ask,
                    on_received=None, on_received_from=None,
                    on_received_upload=self._on_received_upload,
                    on_upload_start=self._on_upload_start,
                    on_upload_progress=self._on_upload_progress,
                    on_upload_end=self._on_upload_end,
                    keep_failed_dir=None,
                )
                try:
                    quic_server = ShareQuicServer(
                        info.ipv6_link_local, info.name, self.quic_port,
                        server.cert_path, server.key_path, quic_ctx,
                    )
                    quic_server.start()
                except Exception as exc:
                    LOG.warning("HTTP/3 (QUIC) receiver did not start (using HTTPS only): %s", exc)
                    quic_server, quic_ctx = None, None
            mdns = LinkLocalMdns(
                ifname=info.name, host_label=self.host_label, ipv6=info.ipv6_link_local,
                port=server.actual_port, flags=self.flags, on_peer=self._on_mdns_peer,
                reannounce_interval=5.0,
                on_source=lambda ip: self._neighbor(ip, register=False),
                quic_instance=self.quic_instance if quic_server else None,
                quic_port=quic_server.actual_port if quic_server else 0,
            )
            mdns.start()
            learner: Optional[_awdl.NeighborLearner] = None
            if self.neighbors:
                learner = _awdl.NeighborLearner(info.name, local_mac=info.mac)
                if not learner.start():
                    learner = None
        except Exception as exc:
            LOG.warning("AWDL did not start: %s", exc)
            with self._lock:
                self.starting = False
                self.status, self.status_detail = "error", f"AWDL did not start: {exc}"
            _awdl.bring_interface_down(self.ifname)
            self._send_state()
            return
        with self._lock:
            self._info, self._server, self._mdns = info, server, mdns
            self._quic_server, self._quic_ctx = quic_server, quic_ctx
            self._neigh_learner = learner
            self.enabled, self.starting = True, False
            self.status, self.status_detail = "on", ""
            if self.discoverable and self.receive_until is None:
                self.receive_until = 0
                if self.receive_mode == "off":
                    self.receive_mode = "everyone"
                self._open_window_locked()
            self._stop.clear()
            self._loop_thread = threading.Thread(target=self._loop, name="awdl-loop", daemon=True)
            self._loop_thread.start()
            if self._browsers:
                self._start_ble_advert_locked()
        LOG.info("AWDL on: [%s%%%s]:%d%s as %s", info.ipv6_link_local, info.name,
                 server.actual_port,
                 f" (HTTP/3 UDP {quic_server.actual_port})" if quic_server else "",
                 self.computer_name)
        self._send_state()

    def _shutdown_locked(self) -> list:
        """Turn off under the lock; returns the stops to run once the lock is released.

        The mDNS reader and the HTTPS request threads call back into the engine and take the lock,
        and stopping them joins them: joined under the lock, a peer frame or a request in flight
        would wait for the lock until the join timed out. Hardening; not seen to fail.
        """
        self._close_window_locked(announce=True)
        for offer in self._offers.values():
            if offer.decision is None:
                offer.decision = False
                offer.done.set()
                self._emit("offer-closed", {"id": offer.id, "outcome": "gone"})
        for t in self._transfers.values():
            if t.state in ("waiting", "sending") and t.client is not None:
                t.cancelled = True
                t.client.close()
            elif t.state == "receiving" and t.cancel_fn is not None:
                t.cancelled = True
                try:
                    t.cancel_fn()
                except Exception:
                    pass
        self._stop.set()
        self._stop_ble_advert_locked()
        stops = [x.stop for x in (self._neigh_learner, self._mdns, self._quic_server, self._server) if x]
        self._neigh_learner = self._mdns = self._quic_server = self._quic_ctx = self._server = None
        self._peers.clear()
        self._pending_in.clear()
        self._upload_map.clear()
        self._seeded.clear()
        self._neigh_seeded.clear()
        self.enabled = False
        if self._info is not None:
            _awdl.clear_awdl_service_tlvs()
            _awdl.bring_interface_down(self.ifname)
        self._info = None
        self._send_peers()
        return stops

    @staticmethod
    def _run_stops(stops: list) -> None:
        for stop in stops:
            try:
                stop()
            except Exception as exc:  # one failing stop must not keep the other running
                LOG.debug("stop: %s", exc)

    def shutdown(self) -> None:
        stops = []
        with self._lock:
            if self.enabled:
                stops = self._shutdown_locked()
        self._run_stops(stops)
        if self._tmp is not None:
            self._tmp.cleanup()

    def set_name(self, name: str) -> str:
        """Change the name other devices show; returns it cleaned (ValueError if unusable).

        It takes effect at once for /Discover answers and our own requests. The mDNS host label
        and the ARPA label follow it the next time AWDL comes on.
        """
        clean = clean_display_name(name)
        with self._lock:
            self.computer_name = clean
            if self._mdns is None:  # while on, mDNS and the service TLVs keep the label they began with
                self.host_label = dns_label(clean)
            server = self._server
            if server is not None:
                server.computer_name = clean
                httpd = getattr(server, "_httpd", None)
                if httpd is not None:
                    httpd.computer_name = clean
            if self._quic_ctx is not None:
                self._quic_ctx.computer_name = clean
        LOG.info("Name: %s", clean)
        self._send_state()
        return clean

    # ------------------------------------------------------ receiving window

    def set_receive_mode(self, mode: str, seconds: int = 0) -> None:
        """Set receiving mode: 'off', 'contacts' (Known Devices Only), or 'everyone'."""
        mode = mode.strip().lower()
        if mode not in RECEIVE_MODES:
            raise ValueError(f"unsupported receive mode: {mode!r} (expected one of {RECEIVE_MODES})")
        with self._lock:
            if mode == "off":
                self.receive_mode = "off"
                self.discoverable = False
                self._close_window_locked(announce=True)
                self._send_state()
                return
            self.receive_mode = mode
            if not self.enabled:
                if seconds != 0:
                    raise RuntimeError("AWDL is off")
                self.discoverable = True
                self._send_state()
                return
            self.discoverable = seconds == 0
            already = self.receive_until is not None
            self.receive_until = 0 if seconds == 0 else time.monotonic() + seconds
            if not already:
                self._open_window_locked()
        if already:
            self._trigger_wake_announce()
        self._send_state()

    def set_receiving(self, seconds: int) -> None:
        """Be visible to everyone nearby for `seconds` (0: until turned off; negative: off now).

        0 is a setting that stays: while AWDL is off it is remembered and applied when it comes on.
        """
        if seconds < 0:
            self.set_receive_mode("off")
        else:
            mode = self.receive_mode if self.receive_mode in ("contacts", "everyone") else "everyone"
            self.set_receive_mode(mode, seconds=seconds)

    def _open_window_locked(self) -> None:
        # Keep AWDL beacon service TLVs compact (_airdrop._tcp only) for maximum iPadOS/iOS
        # compatibility; _asquic._udp is still advertised in full link-local mDNS responses.
        try:
            self._svc_tlvs = _awdl.build_share_service_tlvs(
                instance_id=self.instance_id, host_label=self.host_label,
                port=self._server.actual_port, flags=self.flags)
            _awdl.set_awdl_service_tlvs(self._svc_tlvs)
        except ValueError as exc:
            LOG.debug("No AWDL service TLVs: %s", exc)
            self._svc_tlvs = b""
        self._mdns.instance_id = self.instance_id
        threading.Thread(target=self._mdns.announce_burst, kwargs={"count": 3, "interval": 0.2},
                         daemon=True).start()
        self._session_watch = _awdl.SessionWatch(_awdl.clear_awdl_service_tlvs, self._republish,
                                                 quiet=self.quiet_seconds)
        if self.use_ble:
            self._wake = BlueZWakeListener(
                adapter_index=self.hci,
                on_wake=lambda _p: self._trigger_wake_announce())
            self._wake.start()
        LOG.info("Receiving: visible as %s", self.computer_name)

    def _trigger_wake_announce(self) -> None:
        """Async multi-wave mDNS burst covering both immediate and delayed (+1..4 s) iOS AWDL sync."""
        now = time.monotonic()
        with self._lock:
            if self.receive_until is None or self._mdns is None:
                return
            if now - self._last_wake_announce < 1.5:
                return
            self._last_wake_announce = now
            mdns = self._mdns

        def _waves() -> None:
            for delay in (0.0, 0.4, 0.7, 1.1, 1.6):
                if delay > 0 and self._stop.wait(delay):
                    return
                with self._lock:
                    if self.receive_until is None or self._mdns is not mdns:
                        return
                try:
                    mdns.announce()
                except Exception as exc:
                    LOG.debug("wake announce failed: %s", exc)
                    return

        threading.Thread(target=_waves, name="awdl-wake-mdns", daemon=True).start()

    def _close_window_locked(self, announce: bool) -> None:
        if self.receive_until is None:
            return
        self.receive_until = None
        if self._mdns is not None:
            if announce:
                try:
                    self._mdns.announce(ttl=0)  # goodbye: drop us from their lists now
                except Exception as exc:
                    LOG.debug("mDNS goodbye: %s", exc)
            self._mdns.instance_id = None
        if self._svc_tlvs:
            _awdl.clear_awdl_service_tlvs()
            self._svc_tlvs = b""
        self._session_watch = None
        if self._wake is not None:
            self._wake.stop()
            self._wake = None
        LOG.info("Receiving: closed")

    def _republish(self) -> None:
        with self._lock:
            if self.receive_until is None:
                return
            if self._svc_tlvs:
                _awdl.set_awdl_service_tlvs(self._svc_tlvs)
            self._seeded.clear()
            self._neigh_seeded.clear()
            mdns = self._mdns
        if mdns is not None:
            mdns.announce_burst(count=3, interval=0.2)

    # ------------------------------------------------------ incoming offers

    def _on_ask(self, offer: IncomingOffer) -> bool:
        """Runs on the request's thread: holds the /Ask until a decision (or auto-accepts trusted peers)."""
        trusted_dev = self.trust.match(sender_id=offer.sender_id, name=offer.sender_name)
        with self._lock:
            if self.receive_until is None or self.receive_mode == "off":
                LOG.info("Ask from %s while not receiving: declined", offer.sender_name)
                return False
            if self.receive_mode == "contacts" and trusted_dev is None:
                LOG.info("Ask from untrusted sender %s (%s) in Known Devices mode: declined",
                         offer.sender_name, offer.sender_id or "no-id")
                return False
            held = Offer(id=f"o{next(self._ids)}", sender=offer.sender_name, model=offer.sender_model,
                         files=list(offer.files), items=list(offer.items), remote=offer.remote_addr,
                         icon=offer.icon, total_bytes=offer.total_bytes, sender_id=offer.sender_id,
                         trusted=trusted_dev is not None,
                         deadline=time.monotonic() + self.ask_timeout)
            auto_accept = bool(trusted_dev is not None and trusted_dev.auto_accept)
            if not auto_accept:
                self._offers[held.id] = held
        LOG.info("Ask %s from %s (%s, trusted=%s, auto=%s): %d file(s), %d item(s), %d bytes",
                 held.id, held.sender, held.model, held.trusted, auto_accept,
                 len(held.files), len(held.items), held.total_bytes)
        if auto_accept:
            held.decision = True
            answered = True
        else:
            self._emit("offer", held.as_dict())
            answered = held.done.wait(self.ask_timeout)
        norm_remote = held.remote.split("%", 1)[0].lower()
        t: Optional[Transfer] = None
        items_only = bool(held.items and not held.files)
        with self._lock:
            if not answered and held.decision is None:
                held.decision = False
                outcome = "expired"
            else:
                outcome = "accepted" if held.decision else "declined"
            self._offers.pop(held.id, None)
            if held.decision:
                t = Transfer(id=f"t{next(self._ids)}", direction="in", peer=held.sender,
                             files=[f["name"] for f in held.as_dict()["files"]],
                             state="done" if items_only else "receiving",
                             total_bytes=held.total_bytes, remote=norm_remote,
                             trusted=bool(held.trusted or held.trust_on_accept))
                self._transfers[t.id] = t
                if not items_only:
                    self._pending_in.setdefault(norm_remote, deque()).append(t.id)
        if not auto_accept:
            self._emit("offer-closed", {"id": held.id, "outcome": outcome})
        if held.decision and held.trust_on_accept:
            self.trust_device(name=held.sender, model=held.model,
                              sender_id=held.sender_id, auto_accept=True)
        if held.decision and t is not None:
            self._send_transfer(t)
            if held.items:
                for kind, val in extract_handoff_items(held.items):
                    self._emit("handoff", {
                        "sender": held.sender,
                        "kind": kind,
                        "value": val,
                        "auto_open": kind == "url",
                    })
                if self.on_items is not None:
                    try:
                        self.on_items(list(held.items), held.sender)
                    except Exception as exc:
                        LOG.debug("on_items handler failed: %s", exc)
        return bool(held.decision)

    def answer(self, offer_id: str, accept: bool, trust: bool = False) -> bool:
        with self._lock:
            offer = self._offers.get(offer_id)
            if offer is None or offer.decision is not None:
                return False
            offer.decision = bool(accept)
            offer.trust_on_accept = bool(accept and trust)
        offer.done.set()
        return True

    def _on_upload_start(self, upload_id: str, remote: str, total_hdr: int,
                         cancel_fn: Callable[[], None]) -> None:
        norm_remote = remote.split("%", 1)[0].lower()
        transport = "h3" if upload_id.startswith("h3-") else "https"
        with self._lock:
            t: Optional[Transfer] = None
            q = self._pending_in.get(norm_remote)
            while q:
                tid = q.popleft()
                cand = self._transfers.get(tid)
                if cand is not None and cand.state == "receiving":
                    t = cand
                    break
            if t is None:
                t = Transfer(id=f"t{next(self._ids)}", direction="in", peer=norm_remote,
                             files=[], state="receiving", remote=norm_remote, transport=transport)
                self._transfers[t.id] = t
            t.transport = transport
            t.cancel_fn = cancel_fn
            if total_hdr > 0 and (t.total_bytes == 0 or total_hdr > t.total_bytes):
                t.total_bytes = total_hdr
            self._upload_map[upload_id] = t.id
        self._send_transfer(t)

    def _on_upload_progress(self, upload_id: str, remote: str, done_bytes: int, total_hdr: int) -> None:
        with self._lock:
            tid = self._upload_map.get(upload_id)
            t = self._transfers.get(tid) if tid else None
            if t is None or t.state != "receiving":
                return
            t.done_bytes = done_bytes
            if total_hdr > 0 and total_hdr > t.total_bytes:
                t.total_bytes = total_hdr
        self._send_transfer(t)

    def _on_upload_end(self, upload_id: str, remote: str, ok: bool, error: str) -> None:
        with self._lock:
            tid = self._upload_map.pop(upload_id, None)
            t = self._transfers.get(tid) if tid else None
            if t is None:
                return
            t.cancel_fn = None
            if ok:
                return
            if t.cancelled or error == "cancelled":
                t.state = "cancelled"
            elif t.state == "receiving":
                t.state = "failed"
                t.error = error or "upload failed"
        self._send_transfer(t)

    def _on_received_upload(self, upload_id: str, paths: list[Path], remote: str) -> None:
        norm_remote = remote.split("%", 1)[0].lower()
        with self._lock:
            tid = self._upload_map.get(upload_id)
            t = self._transfers.get(tid) if tid else None
            if t is None:
                t = next((x for x in reversed(list(self._transfers.values()))
                          if x.direction == "in" and x.state == "receiving" and x.remote == norm_remote), None)
            if t is None:
                t = Transfer(id=f"t{next(self._ids)}", direction="in", peer=norm_remote,
                             files=[p.name for p in paths], state="receiving", remote=norm_remote)
                self._transfers[t.id] = t
            elif not t.files:
                t.files = [p.name for p in paths]
            t.cancel_fn = None
        if self.deliver is not None:
            # Emit HandoffReceived for any incoming .webloc bookmark files too.
            self._emit_webloc_handoffs(paths, t.peer)
            # Deliver on a background worker so multiple simultaneous uploads and HTTP/3 never stall.
            threading.Thread(
                target=self._deliver_transfer, args=(t, list(paths)),
                name=f"awdl-deliver-{t.id}", daemon=True,
            ).start()
            return
        self._emit_webloc_handoffs(paths, t.peer)
        t.paths = [str(p) for p in paths]
        if t.total_bytes == 0:
            t.total_bytes = sum(p.stat().st_size for p in paths if p.exists() and p.is_file())
        t.done_bytes = max(t.done_bytes, t.total_bytes)
        t.state = "done"
        self._send_transfer(t)

    def _emit_webloc_handoffs(self, paths: list[Path], sender: str) -> None:
        for p in paths:
            if p.suffix.lower() == ".webloc" and p.is_file():
                try:
                    url = parse_webloc_bytes(p.read_bytes())
                except OSError:
                    url = None
                if url:
                    self._emit("handoff", {
                        "sender": sender,
                        "kind": "url",
                        "value": url,
                        "auto_open": True,
                    })

    def _deliver_transfer(self, t: Transfer, paths: list[Path]) -> None:
        assert self.deliver is not None
        try:
            final = self.deliver(paths, t)
        except Exception as exc:
            LOG.warning("Delivering %d file(s) failed: %s", len(paths), exc)
            t.state, t.error = "failed", f"could not save the files: {exc}"
            self._send_transfer(t)
            return
        t.paths = [str(p) for p in final]
        t.done_bytes = max(t.done_bytes, t.total_bytes)
        t.state = "done"
        self._send_transfer(t)

    def _on_received(self, paths: list[Path], remote: str) -> None:
        self._on_received_upload("", paths, remote)

    # ------------------------------------------------------------- browsing

    def browse(self, on: bool) -> None:
        """Look for nearby devices (reference counted: every True needs a False)."""
        with self._lock:
            self._browsers = max(0, self._browsers + (1 if on else -1))
            if self.enabled:
                if self._browsers:
                    self._start_ble_advert_locked()
                else:
                    self._stop_ble_advert_locked()
        self._send_state()

    def _start_ble_advert_locked(self) -> None:
        if self.use_ble and self._adv is None:
            self._adv = BlueZAdvertiser(adapter_index=self.hci)
            if not self._adv.start(build_wake_payload(self.trust.contacts())):
                self._adv = None

    def _stop_ble_advert_locked(self) -> None:
        if self._adv is not None:
            self._adv.stop()
            self._adv = None

    def _on_mdns_peer(self, peer: SharePeer) -> None:
        if peer.instance_id == self.instance_id:
            return
        self._neighbor(peer.ipv6, register=False)
        qport = 0
        mdns = self._mdns
        if mdns is not None:
            eps = mdns.asquic_endpoints(peer.host_name)
            if eps:
                qport = eps[0][2]
        with self._lock:
            known = self._peers.get(peer.instance_id)
            if known is None:
                self._peers[peer.instance_id] = Peer(id=peer.instance_id, ipv6=peer.ipv6, port=peer.port,
                                                     host=peer.host_name, flags=peer.flags, quic_port=qport)
                changed = True
            else:
                changed = (qport != 0 and known.quic_port != qport)
                known.ipv6, known.port, known.last_seen = peer.ipv6, peer.port, time.monotonic()
                if qport:
                    known.quic_port = qport
        if changed:
            self._send_peers()

    def _resolve(self, peer_id: str) -> None:
        """Ask a new peer its name and model (/Discover), off the loop thread."""
        try:
            with self._lock:
                peer = self._peers.get(peer_id)
                info = self._info
            if peer is None or info is None:
                return
            client = ShareClient(ipv6=peer.ipv6, port=peer.port, ifindex=info.ifindex,
                                   sender_name=self.computer_name, sender_model=self.model, timeout=5.0)
            try:
                reply = client.discover()
            finally:
                client.close()
            with self._lock:
                peer = self._peers.get(peer_id)
                if peer is None:
                    return
                peer.name = str(reply.get("ReceiverComputerName") or peer.name)
                peer.model = str(reply.get("ReceiverModelName") or peer.model)
                peer.takes_files = reply.get("IsAirDropable", True) is not False
                peer.resolved = True
                peer.resolve_fails = 0
                peer.next_resolve_at = 0.0
            self._send_peers()
        except Exception as exc:
            LOG.debug("/Discover to %s: %s", peer_id, exc)
            with self._lock:
                peer = self._peers.get(peer_id)
                if peer is not None:
                    peer.resolve_fails += 1
                    delay = min(15.0, 2.0 * (2 ** min(peer.resolve_fails - 1, 3)))
                    peer.next_resolve_at = time.monotonic() + delay
        finally:
            with self._lock:
                self._resolving.discard(peer_id)

    # -------------------------------------------------------------- sending

    def send(self, peer_id: str, paths: Sequence[Path], names: Optional[Sequence[str]] = None,
             on_finished: Optional[Callable[[Transfer], None]] = None) -> str:
        """Send files to a peer from the list. Returns the transfer ID at once."""
        with self._lock:
            if not self.enabled:
                raise RuntimeError("AWDL is off")
            peer = self._peers.get(peer_id)
            if peer is None:
                raise KeyError(f"no such device: {peer_id}")
            paths = [Path(p) for p in paths]
            t = Transfer(id=f"t{next(self._ids)}", direction="out", peer=peer.as_dict()["name"],
                         files=list(names) if names else [p.name for p in paths],
                         total_bytes=total_paths_size(paths))
            self._transfers[t.id] = t
            info = self._info
            self._browsers += 1  # keep the BLE wake and our queries going until it ends
            self._start_ble_advert_locked()
        self._send_transfer(t)
        threading.Thread(target=self._send_worker, args=(t, peer, info, paths, on_finished),
                         name=f"awdl-send-{t.id}", daemon=True).start()
        return t.id

    def _send_worker(self, t: Transfer, peer: Peer, info, paths: list[Path], on_finished) -> None:
        try:
            self._neighbor(peer.ipv6, register=False)

            def _asking(_reply: dict) -> None:
                t.state = "waiting"
                self._send_transfer(t)

            last = [0.0]

            def _progress(done: int, total: int) -> None:
                if t.cancelled:
                    raise ConnectionAbortedError("cancelled")
                t.state = "sending"
                # framed body size differs from the files' size: scale to the files
                t.done_bytes = int(t.total_bytes * done / total) if total else done
                now = time.monotonic()
                if now - last[0] > 0.25 or done >= total:
                    last[0] = now
                    self._send_transfer(t)

            sent_ok = False
            qport = peer.quic_port
            if not qport and self._mdns is not None:
                eps = self._mdns.asquic_endpoints(peer.host)
                if eps:
                    qport = eps[0][2]
            quic_ok_now = time.monotonic() >= peer.quic_unpaired_until
            if self.use_quic and qport and quic_ok_now and quic_available() and not t.cancelled:
                qcls = make_quic_client(ShareClient, info.name)
                qclient = qcls(ipv6=peer.ipv6, port=qport, ifindex=info.ifindex,
                               sender_name=self.computer_name, sender_model=self.model,
                               timeout=5.0)
                t.client = qclient
                t.transport = "h3"
                try:
                    qclient.send_files(paths, on_asking=_asking, progress=_progress)
                    sent_ok = True
                except PermissionError:
                    raise
                except Exception as exc:
                    if t.cancelled:
                        raise
                    msg = str(exc)
                    if "0x174" in msg or "TLS alert" in msg or "certificate" in msg.lower():
                        # Unpaired Apple peer requires paired mTLS on _asquic._udp; skip QUIC probe
                        # for 120 s so subsequent transfers go straight to HTTPS with 0 ms delay.
                        peer.quic_unpaired_until = time.monotonic() + 120.0
                    LOG.info("HTTP/3 send %s to %s failed (%s); falling back to HTTPS",
                             t.id, t.peer, msg or exc.__class__.__name__)
                finally:
                    qclient.close()
                    t.client = None

            if not sent_ok:
                t.transport = "https"
                for attempt in range(2):
                    client = ShareClient(ipv6=peer.ipv6, port=peer.port, ifindex=info.ifindex,
                                         sender_name=self.computer_name, sender_model=self.model)
                    t.client = client
                    try:
                        client.send_files(paths, on_asking=_asking, progress=_progress)
                        break
                    except OSError as exc:
                        if attempt == 0 and not t.cancelled and "Connection refused" in str(exc):
                            if self._mdns is not None:
                                self._mdns.send_query()
                            time.sleep(1.2)
                            continue
                        if "Connection refused" in str(exc):
                            raise RuntimeError(
                                "Peer refused connection (on iPhone/iPad, set AirDrop to 'Everyone for 10 Minutes')"
                            ) from exc
                        raise
                    finally:
                        client.close()
                        t.client = None
            t.state, t.done_bytes = "done", t.total_bytes
        except PermissionError:
            t.state = "declined"
        except Exception as exc:
            if t.cancelled:
                t.state = "cancelled"
            else:
                t.state, t.error = "failed", str(exc) or exc.__class__.__name__
                LOG.warning("Send %s to %s failed: %s", t.id, t.peer, t.error)
        finally:
            t.client = None
            self._send_transfer(t)
            self.browse(False)
            if on_finished is not None:
                try:
                    on_finished(t)
                except Exception as exc:
                    LOG.debug("send cleanup: %s", exc)

    def cancel(self, transfer_id: str) -> bool:
        with self._lock:
            t = self._transfers.get(transfer_id)
            if t is None or t.state not in ("waiting", "sending", "receiving"):
                return False
            t.cancelled = True
            client = t.client
            cancel_fn = t.cancel_fn
        if client is not None:
            client.close()
        if cancel_fn is not None:
            try:
                cancel_fn()
            except Exception:
                pass
        return True

    def send_url(self, peer_id: str, url: str, title: str = "Link") -> str:
        """Send a URL as a .webloc bookmark over AWDL so Apple/Linux peers open it directly."""
        safe = "".join(c if c.isalnum() or c in " -_." else "_" for c in title).strip() or "Link"
        tmp = Path(tempfile.mkdtemp(prefix="aurora-url-"))
        webloc = tmp / f"{safe[:64]}.webloc"
        webloc.write_bytes(build_webloc_bytes(url))
        import shutil
        return self.send(peer_id, [webloc], names=[webloc.name],
                         on_finished=lambda _t: shutil.rmtree(tmp, ignore_errors=True))

    def send_text(self, peer_id: str, text: str, title: str = "Clipboard") -> str:
        """Send a UTF-8 text snippet (or URL if http/https) to a peer over AWDL."""
        stripped = text.strip()
        if stripped.startswith(("http://", "https://")) and "\n" not in stripped and " " not in stripped:
            return self.send_url(peer_id, stripped, title=title)
        tmp = Path(tempfile.mkdtemp(prefix="aurora-txt-"))
        txt_file = tmp / f"{title[:48]}.txt"
        txt_file.write_text(text, encoding="utf-8")
        import shutil
        return self.send(peer_id, [txt_file], names=[txt_file.name],
                         on_finished=lambda _t: shutil.rmtree(tmp, ignore_errors=True))

    def clear_finished(self) -> None:
        with self._lock:
            for tid in [k for k, t in self._transfers.items()
                        if t.state in ("done", "declined", "failed", "cancelled")]:
                del self._transfers[tid]

    # ----------------------------------------------------------------- loop

    def _neighbor(self, ipv6: str, register: bool = False) -> None:
        if not self.neighbors or self._info is None:
            return
        addr = ipv6.split("%", 1)[0].strip().lower()
        if not addr:
            return
        if not register:
            with self._lock:
                if addr in self._neigh_seeded:
                    return
                self._neigh_seeded.add(addr)
        res = _awdl.ensure_peer_neighbor(self._info.name, ipv6, register=register)
        if res is None and not register:
            with self._lock:
                self._neigh_seeded.discard(addr)

    def _on_peer_addr(self, remote_ip: str) -> None:
        if self.neighbors and self._info is not None:
            threading.Thread(target=self._neighbor, args=(remote_ip, False), daemon=True).start()

    def _loop(self) -> None:
        last_query = 0.0
        while not self._stop.wait(0.5):
            now = time.monotonic()
            with self._lock:
                if not self.enabled:
                    return
                if self.receive_until and now >= self.receive_until:
                    self._close_window_locked(announce=True)
                    window_closed = True
                else:
                    window_closed = False
                watch = self._session_watch
                browsing = self._browsers > 0
                mdns = self._mdns
                gone = [k for k, p in self._peers.items() if now - p.last_seen > PEER_TTL]
                for k in gone:
                    del self._peers[k]
                to_resolve = [k for k, p in self._peers.items()
                              if not p.resolved and k not in self._resolving and now >= p.next_resolve_at]
                self._resolving.update(to_resolve)
            if window_closed:
                self._send_state()
            if gone:
                self._send_peers()
            if watch is not None:
                watch.poll()
            if self.neighbors:
                new_link_peer = False
                for mac in _awdl.read_awdl_link_peers():
                    if mac not in self._seeded:
                        self._seeded.add(mac)
                        new_link_peer = True
                        self._neighbor(_awdl.mac_to_eui64_link_local(mac), register=False)
                if new_link_peer and self.receive_until is not None:
                    self._trigger_wake_announce()
            if browsing and mdns is not None and now - last_query >= 1.0:
                last_query = now
                mdns.send_query()
                if self.use_quic:
                    mdns.send_query(ASQUIC_SERVICE)
                for peer in _awdl.read_awdl_service_peers(ifname=self.ifname):
                    self._on_mdns_peer(peer)
                # Refresh quic_port on already-known peers if _asquic arrived slightly after _airdrop.
                q_changed = False
                with self._lock:
                    for p in self._peers.values():
                        if not p.quic_port:
                            eps = mdns.asquic_endpoints(p.host)
                            if eps:
                                p.quic_port = eps[0][2]
                                q_changed = True
                if q_changed:
                    self._send_peers()
            for k in to_resolve:
                threading.Thread(target=self._resolve, args=(k,), daemon=True).start()


def _boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return ""
