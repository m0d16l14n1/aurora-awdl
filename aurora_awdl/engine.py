# SPDX-License-Identifier: GPL-2.0-only
"""The AWDL engine behind the desktop service: one object that owns the AWDL interface.

It does what the `receive`, `discover` and `send` commands do, but long-running and driven by
calls instead of flags, so a front-end can:

- turn AWDL on and off (the AWDL interface goes up and down with it);
- take files from known devices or from everyone, also for a time only ("Everyone for 10 Minutes");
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

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import hashlib
import itertools
import logging
from pathlib import Path
import re
import shutil
import socket
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Callable, Optional, Sequence
import uuid

from . import awdl as _awdl
from .archive import total_paths_size
from .ble import (
    HANDOFF_TLV_TYPE,
    BlueZAdvertiser,
    BlueZWakeListener,
    ContinuityFrame,
    HandoffFrame,
    build_wake_payload,
    decode_continuity_frame,
)
from .continuity import build_webloc_bytes, extract_handoff_items, parse_webloc_bytes
from .http_proto import ShareClient, ShareServer, IncomingOffer
from .mdns import ASQUIC_SERVICE, DEFAULT_SHARE_FLAGS, SharePeer, LinkLocalMdns
from .names import clean_display_name, dns_label, shown_name
from .quic import ShareQuicServer, make_quic_client, quic_available
from .trust import RECEIVE_MODES, TrustStore, own_sender_id
from .upload import PART_PREFIX, UploadGrants, peer_key

LOG = logging.getLogger("aurora-awdl.engine")

# How long an incoming request waits for an answer. A Mac shows "Waiting" until we answer, an
# iPhone gives up after about two minutes.
ASK_TIMEOUT = 110.0
# A device not heard from for this long leaves the list. One that says goodbye leaves at once; this
# is for the ones that walk away, and AWDL has gaps of some 20 s.
PEER_TTL = 40.0
# Requests that may wait for an answer at the same time, in all and from one device: the rest are
# declined, so nobody can bury the desktop in prompts.
MAX_OFFERS = 8
MAX_OFFERS_PER_PEER = 2
# Finished transfers kept in the list
KEEP_FINISHED = 50
# A bookmark file is a few hundred bytes; anything big with that name is something else
MAX_WEBLOC = 64 * 1024
# How long stopping waits for received files that are being moved to Downloads
SAVE_ON_EXIT = 10.0
# seconds; a device that has something to paste says so for two minutes
COPY_REPEATS = 150.0
# An iPhone that has just been woken shows up in the list some seconds before it takes connections.
REFUSED_FOR = 12.0  # seconds: so long a device may refuse us before we give up
REFUSED_AGAIN = 1.2
# After a start that failed: how long until the next try, the last one from then on
RETRY_AFTER = (10.0, 30.0, 60.0, 120.0, 300.0)
LINK_CHECK = 2.0  # seconds between looks at the interface
LINK_CHECKS_BAD = 4  # that many bad ones in a row, and AWDL starts again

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


def peer_id(instance: str) -> str:
    """What front-ends call a device: its mDNS instance if that is a plain word, as Apple's always
    are, else a word made from it. The device chooses the instance, and it may hold anything; an ID
    ends up on command lines and in object paths."""
    if re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z-]{0,62}", instance):
        return instance
    return "x" + hashlib.sha256(instance.encode("utf-8", "surrogatepass")).hexdigest()[:16]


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
    resolve_fails: int = 0
    next_resolve_at: float = 0.0
    last_seen: float = field(default_factory=time.monotonic)

    @property
    def kind(self) -> str:
        return device_kind(self.model, self.name)

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name or shown_name(self.host.split(".")[0], "Apple device"),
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
        files_out = [{"name": shown_name(f.get("FileName"), limit=255), "type": str(f.get("FileType", "")),
                      "is_dir": bool(f.get("FileIsDirectory", False))} for f in self.files]
        if not files_out and self.items:
            for item in self.items:
                label = (str(item.get("URL") or item.get("String") or item.get("Title") or "Link")
                         if isinstance(item, dict) else str(item))
                files_out.append({"name": shown_name(label, limit=120), "type": "public.url", "is_dir": False})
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
    peer_id: str = ""  # in the list of peers; "" if it was not in there. Two may have the same name.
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
    # Incoming: accepted, but the sender has not begun to send yet (monotonic time of the yes)
    awaiting_since: float = 0.0
    # Incoming: the user pressed Accept for this very request (a known device is let in without)
    by_hand: bool = False
    # Incoming: the request said that one of the files is a link
    has_link: bool = False

    @property
    def finished(self) -> bool:
        return self.state in ("done", "declined", "failed", "cancelled")

    def as_dict(self) -> dict:
        return {
            "id": self.id, "direction": self.direction, "peer": self.peer, "peer_id": self.peer_id,
            "files": self.files, "state": self.state, "done": self.done_bytes, "total": self.total_bytes,
            "error": self.error, "paths": self.paths, "transport": self.transport,
            "trusted": self.trusted,
        }


class UnknownPeer(KeyError):
    """The device is not in the list (any more)."""

    def __str__(self) -> str:
        return "That device is no longer nearby"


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
        for part in self.staging_dir.glob(PART_PREFIX + "*"):  # cut off when we were killed
            shutil.rmtree(part, ignore_errors=True)
        self.cert_dir = cert_dir
        self.host_label = dns_label(self.computer_name)
        self.instance_id = hashlib.sha256(
            f"aurora-awdl\0{_boot_id()}\0{self.host_label}".encode()).hexdigest()[:12]
        self.quic_instance = str(uuid.uuid5(
            uuid.NAMESPACE_DNS, f"aurora-awdl-quic.{_boot_id()}.{self.host_label}")).upper()

        self.sender_id = own_sender_id()

        self._lock = threading.RLock()
        # Held while AWDL comes up or goes down, so that one ends before the other begins.
        # Taken before _lock, never the other way round.
        self._life = threading.Lock()
        self._start_cancel = threading.Event()
        # The Bluetooth tools take seconds when the adapter is busy: never under _lock
        self._ble_jobs = ThreadPoolExecutor(max_workers=1, thread_name_prefix="awdl-ble")
        self._ids = itertools.count(1)
        self.wanted = False  # what the user asked for; the rest is how far we got with it
        self.enabled = False
        self.starting = False
        self.status = "off"  # off, starting, on, unavailable, error
        self.status_detail = ""
        self.receive_until: Optional[float] = None  # _boottime(); None: not receiving; 0: no end
        self.receive_mode = "off"  # off | contacts | everyone
        # What holds without a time limit: kept while AWDL is off, applied whenever it comes on
        self.lasting_mode = "off"
        self.until = 0  # when a time limit ends, as a time of day (time.time()); 0: there is none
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
        self._uploads = UploadGrants()  # accepted requests, by transfer ID
        self._saving: set[threading.Thread] = set()  # moving received files to where they belong
        self._upload_map: dict[str, str] = {}  # upload_id -> transfer ID
        self._seeded: set[str] = set()
        self._neigh_seeded: set[str] = set()
        self._link_bad = 0
        self._last_wake_announce = 0.0
        self._copies_heard: dict[tuple[int, int], float] = {}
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
                receiving, remaining = True, max(0, int(until - _boottime()))
            return {
                "available": self.available(),
                "wanted": self.wanted,
                "enabled": self.enabled,
                "status": self.status,
                "detail": self.status_detail,
                "receiving": receiving,
                "remaining": remaining,
                "discoverable": self.lasting_mode != "off" or receiving,
                "receive_mode": self.receive_mode if receiving else self.lasting_mode,
                "lasting_mode": self.lasting_mode,
                "until": self.until if receiving else 0,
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
            self._ble_advert_sync(refresh=True)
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
        """Turn AWDL on (the interface up, our receiver listening) or off. Returns at once.

        On stays wanted until it is turned off: a start that fails is tried again, and so is one
        that has no interface yet or loses it.
        """
        if not on:
            self.wanted = False
            self._turn_off()
            return
        with self._lock:
            self.wanted = True
            if self.enabled or self.starting:
                return
            self._begin_locked()
        self._send_state()

    def _begin_locked(self) -> None:
        """Start, or start again, in a thread of its own; any earlier one gives up."""
        self._start_cancel.set()
        self._start_cancel = cancel = threading.Event()
        self._starting_locked()
        threading.Thread(target=self._start, args=(cancel,), name="awdl-start", daemon=True).start()

    def _starting_locked(self) -> None:
        self.starting = self.available()
        if self.starting:
            self.status, self.status_detail = "starting", "Starting AWDL…"
        else:
            self.status = "unavailable"
            self.status_detail = _awdl.why_no_interface(self.ifname)[0]

    def _turn_off(self) -> None:
        with self._lock:
            self._start_cancel.set()  # a start under way stops at its next step and cleans up
            if self.status == "off" and not self.enabled and not self.starting:
                return
            self.starting = False
            was_on = self.enabled
            self.status, self.status_detail = "off", ""
        if was_on:
            self._stop_running()  # before returning, so turning on again finds the port free
        self._send_state()

    def _stop_running(self, cancel: Optional[threading.Event] = None) -> None:
        with self._life:
            with self._lock:
                if not self.enabled or (cancel is not None and cancel.is_set()):
                    return
                stops = self._shutdown_locked()
            self._run_stops(stops)

    def _start(self, cancel: threading.Event) -> None:
        """Come up; after a failure try again until it works or is no longer wanted."""
        self._stop_running(cancel)  # still there when the interface was lost under it
        waits = itertools.chain(RETRY_AFTER, itertools.repeat(RETRY_AFTER[-1]))
        while not cancel.is_set():
            if self.available():
                if self._start_once(cancel) or cancel.wait(next(waits)):
                    return
            elif cancel.wait(LINK_CHECK):
                return
            with self._lock:
                if cancel.is_set():
                    return
                before = self.status
                self._starting_locked()
                news = self.status != before
            if news:
                self._send_state()

    def _start_once(self, cancel: threading.Event) -> bool:
        """One try. True: it is on, or was turned off meanwhile."""
        with self._life:
            if cancel.is_set():
                return True  # another start may be running already: leave it alone
            undo: list[Callable[[], object]] = [lambda: _awdl.bring_interface_down(self.ifname)]
            try:
                self._bring_up(cancel, undo)
                return True
            except Exception as exc:
                with self._lock:
                    stops = self._shutdown_locked() if self.enabled else undo[::-1]
                self._run_stops(stops)
                with self._lock:
                    if cancel.is_set():  # turned off meanwhile; the status is already "off"
                        LOG.info("AWDL start cancelled")
                        return True
                    LOG.warning("AWDL did not start: %s", exc)
                    self.starting = False
                    self.status, self.status_detail = "error", f"AWDL did not start: {exc}"
            self._send_state()
        return False

    def _link_trouble(self) -> str:
        """What is wrong with the interface we run on; "" while it is as we left it."""
        info = self._info
        if info is None:
            return ""
        index, up, carrier = _awdl.link_state(self.ifname)
        if not index:
            return "it is gone"
        if index != info.ifindex:
            return "it was replaced by a new one"
        if not up:
            return "something turned it off"
        return "" if carrier else "the driver did not bring it back"

    def _watch_link(self) -> None:
        """Our sockets do not notice when the interface goes: look, and start again on a fresh one."""
        why = self._link_trouble()
        self._link_bad = self._link_bad + 1 if why else 0
        if self._link_bad < LINK_CHECKS_BAD:
            return
        with self._lock:
            if not self.enabled or self.starting:
                return
            LOG.warning("%s stopped working (%s): starting AWDL again", self.ifname, why)
            self._begin_locked()
        self._send_state()

    def _bring_up(self, cancel: threading.Event, undo: list) -> None:
        """Start everything. Each part that runs puts its stop into undo."""
        def go_on() -> None:
            if cancel.is_set():
                raise InterruptedError("turned off while starting")

        go_on()
        # A session that starts with nothing in it is the one peers answer (see quiet_start)
        _awdl.quiet_start(self.ifname, self.quiet_seconds, stop=cancel)
        go_on()
        info = _awdl.ensure_interface_up(self.ifname, stop=cancel)
        go_on()
        if info is None:
            raise RuntimeError(f"{self.ifname} could not be turned on")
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
            uploads=self._uploads,
        )
        server.start()
        undo.append(server.stop)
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
                uploads=self._uploads,  # a sender may ask over one and upload over the other
            )
            # The number HTTPS has, so that a firewall needs one rule; any other if it is taken
            for port in dict.fromkeys((self.quic_port or self.port, self.quic_port)):
                try:
                    quic_server = ShareQuicServer(
                        info.ipv6_link_local, info.name, port,
                        server.cert_path, server.key_path, quic_ctx,
                    )
                    quic_server.start()
                    undo.append(quic_server.stop)
                    break
                except Exception as exc:
                    LOG.warning("HTTP/3 (QUIC) receiver did not start on port %d: %s", port, exc)
                    quic_server = None
            if quic_server is None:
                LOG.warning("Receiving over HTTPS only")
                quic_ctx = None
        mdns = LinkLocalMdns(
            ifname=info.name, host_label=self.host_label, ipv6=info.ipv6_link_local,
            port=server.actual_port, flags=self.flags, on_peer=self._on_mdns_peer,
            on_peer_gone=self._on_mdns_peer_gone,
            reannounce_interval=5.0,
            on_source=lambda ip: self._neighbor(ip, register=False),
            quic_instance=self.quic_instance if quic_server else None,
            quic_port=quic_server.actual_port if quic_server else 0,
        )
        mdns.start()
        undo.append(mdns.stop)
        learner: Optional[_awdl.NeighborLearner] = None
        if self.neighbors:
            learner = _awdl.NeighborLearner(info.name, local_mac=info.mac)
            if learner.start():
                undo.append(learner.stop)
            else:
                learner = None
        with self._lock:
            go_on()
            self._info, self._server, self._mdns = info, server, mdns
            self._quic_server, self._quic_ctx = quic_server, quic_ctx
            self._neigh_learner = learner
            self.enabled, self.starting = True, False
            self.status, self.status_detail = "on", ""
            self.receive_mode, self.until = self.lasting_mode, 0  # a time limit ended with the last run
            if self.lasting_mode != "off":
                self.receive_until = 0
                self._open_window_locked()
            self._link_bad = 0
            self._stop = threading.Event()  # a new one: the old loop must not go on with ours
            self._loop_thread = threading.Thread(target=self._loop, args=(self._stop,),
                                                 name="awdl-loop", daemon=True)
            self._loop_thread.start()
            self._ble_advert_sync()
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
        for t in list(self._transfers.values()):
            self._cancel_locked(t)
        self._stop.set()
        stops = [x.stop for x in (self._neigh_learner, self._mdns, self._quic_server, self._server) if x]
        self._neigh_learner = self._mdns = self._quic_server = self._quic_ctx = self._server = None
        self._peers.clear()
        self._uploads.clear()
        self._upload_map.clear()
        self._seeded.clear()
        self._neigh_seeded.clear()
        self.enabled = False
        self._ble_advert_sync()
        if self._info is not None:
            stops += [_awdl.clear_awdl_service_tlvs, lambda: _awdl.bring_interface_down(self.ifname)]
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
        self._turn_off()
        # A start that was cancelled still has to give the interface back
        if self._life.acquire(timeout=10.0):
            self._life.release()
        self._ble_jobs.shutdown(wait=True)
        # What does not make it in this time is moved at the next start (recover())
        end = time.monotonic() + SAVE_ON_EXIT
        for job in list(self._saving):
            job.join(max(0.0, end - time.monotonic()))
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
        """Who may send to us: 'off', 'contacts' (Known Devices Only) or 'everyone'.

        With `seconds` only for that long, as "Everyone for 10 Minutes" on an iPhone; then what was
        set before holds again. Where that was everyone too it is known devices, or the time would
        end in nothing. Without, it is a setting that stays, also while AWDL is off.
        """
        mode = mode.strip().lower()
        if mode not in RECEIVE_MODES:
            raise ValueError(f"unsupported receive mode: {mode!r} (expected one of {RECEIVE_MODES})")
        with self._lock:
            limited = seconds > 0 and mode != "off"
            if limited:
                if not self.enabled:
                    raise RuntimeError("AWDL is off")
                if self.lasting_mode == mode == "everyone":
                    self.lasting_mode = "contacts"
            else:
                self.lasting_mode = mode
            self.receive_mode = mode
            self.until = int(time.time()) + seconds if limited else 0
            was_open = self.receive_until is not None
            if mode == "off":
                self._close_window_locked(announce=True)
            elif self.enabled:
                self.receive_until = _boottime() + seconds if limited else 0
                if not was_open:
                    self._open_window_locked()
        if was_open and mode != "off":
            self._trigger_wake_announce()
        self._send_state()

    def set_receiving(self, seconds: int) -> None:
        """Take files for `seconds` (0: until turned off; negative: off now)."""
        if seconds < 0:
            self.set_receive_mode("off")
        else:
            self.set_receive_mode(self.receive_mode if self.receive_mode != "off" else "everyone", seconds)

    def _time_is_up_locked(self) -> bool:
        """After the time limit: back to what holds without one. True if anything changed."""
        if not self.receive_until or _boottime() < self.receive_until:
            return False
        self.receive_mode, self.until = self.lasting_mode, 0
        if self.lasting_mode == "off":
            self._close_window_locked(announce=True)
        else:
            self.receive_until = 0
        LOG.info("Receiving: the time is up, now %s", self.receive_mode)
        return True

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
                         name="awdl-announce", daemon=True).start()
        self._session_watch = _awdl.SessionWatch(_awdl.clear_awdl_service_tlvs, self._republish,
                                                 quiet=self.quiet_seconds)
        if self.use_ble:
            self._wake = BlueZWakeListener(
                adapter_index=self.hci,
                on_wake=lambda _p: self._trigger_wake_announce(),
                on_continuity=self._heard_copy)
            self._ble_later(self._wake.start)
        LOG.info("Receiving: visible as %s", self.computer_name)

    def _heard_copy(self, frame: ContinuityFrame) -> None:
        """An Apple device nearby says over Bluetooth that it has something to paste. It repeats that for
        two minutes, so only the first of the same is news."""
        if frame.tlv_type != HANDOFF_TLV_TYPE:
            return
        decoded = decode_continuity_frame(frame)
        if not isinstance(decoded, HandoffFrame) or not decoded.clipboard_ready:
            return
        now, key = time.monotonic(), (decoded.sequence, decoded.auth_tag)
        fresh = now - self._copies_heard.pop(key, float("-inf")) > COPY_REPEATS
        self._copies_heard[key] = now
        while len(self._copies_heard) > 64:
            del self._copies_heard[next(iter(self._copies_heard))]
        if fresh:
            self._emit("copy-nearby", {})

    def _trigger_wake_announce(self) -> None:
        """Async multi-wave mDNS burst covering both immediate and delayed (+1..4 s) iOS AWDL sync."""
        now = time.monotonic()
        with self._lock:
            if self.receive_until is None or self._mdns is None:
                return
            if now - self._last_wake_announce < 1.5:
                return
            self._last_wake_announce = now
            mdns, stop = self._mdns, self._stop

        def _waves() -> None:
            for delay in (0.0, 0.4, 0.7, 1.1, 1.6):
                if delay > 0 and stop.wait(delay):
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
            self._ble_later(self._wake.stop)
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
        # Anyone can take any name, so a name alone is good for being asked, never for being let in
        by_id = self.trust.match(sender_id=offer.sender_id)
        trusted_dev = by_id or self.trust.match(name=offer.sender_name)
        norm_remote = peer_key(offer.remote_addr)
        with self._lock:
            if self.receive_until is None or self.receive_mode == "off":
                LOG.info("Ask from %s while not receiving: declined", offer.sender_name)
                return False
            if self.receive_mode == "contacts" and trusted_dev is None:
                LOG.info("Ask from untrusted sender %s (%s) in Known Devices mode: declined",
                         offer.sender_name, offer.sender_id or "no-id")
                return False
            auto_accept = by_id is not None and by_id.auto_accept
            same = sum(peer_key(o.remote) == norm_remote for o in self._offers.values())
            if not auto_accept and (len(self._offers) >= MAX_OFFERS or same >= MAX_OFFERS_PER_PEER):
                LOG.warning("Ask from %s: %d requests wait already (%d from it): declined",
                            offer.sender_name, len(self._offers), same)
                return False
            held = Offer(id=f"o{next(self._ids)}", sender=shown_name(offer.sender_name, "Unknown"),
                         model=shown_name(offer.sender_model, "Unknown"),
                         files=list(offer.files), items=list(offer.items), remote=offer.remote_addr,
                         icon=offer.icon, total_bytes=offer.total_bytes, sender_id=offer.sender_id,
                         trusted=trusted_dev is not None,
                         deadline=time.monotonic() + self.ask_timeout)
            if not auto_accept:
                self._offers[held.id] = held
        LOG.info("Ask %s from %s (%s, trusted=%s, auto=%s): %d file(s), %d item(s), %d bytes",
                 held.id, held.sender, held.model, held.trusted, auto_accept,
                 len(held.files), len(held.items), held.total_bytes)
        gone = False
        if auto_accept:
            held.decision = True
        else:
            self._emit("offer", held.as_dict())
            while not held.done.wait(min(0.5, max(0.0, held.deadline - time.monotonic()))):
                gone = offer.gone()  # the sender gave up: take the prompt away
                if gone or time.monotonic() >= held.deadline:
                    break
        t: Optional[Transfer] = None
        items_only = bool(held.items and not held.files)
        with self._lock:
            if held.decision is None:
                held.decision = False
                outcome = "gone" if gone else "expired"
            else:
                outcome = "accepted" if held.decision else "declined"
            self._offers.pop(held.id, None)
            if held.decision:
                t = Transfer(id=f"t{next(self._ids)}", direction="in", peer=held.sender,
                             peer_id=self._sender_locked(norm_remote)["peer_id"],
                             files=[f["name"] for f in held.as_dict()["files"]],
                             state="done" if items_only else "receiving",
                             total_bytes=held.total_bytes, remote=norm_remote,
                             trusted=bool(held.trusted or held.trust_on_accept),
                             awaiting_since=0.0 if items_only else time.monotonic(),
                             by_hand=not auto_accept, has_link=any(map(_is_link, held.files)))
                self._add_transfer_locked(t)
                if not items_only:
                    self._uploads.grant(norm_remote, held.files, id=t.id)
                    offer.granted = True
        if not auto_accept:
            self._emit("offer-closed", {"id": held.id, "outcome": outcome})
        if held.decision and held.trust_on_accept:
            self.trust_device(name=held.sender, model=held.model,
                              sender_id=held.sender_id, auto_accept=True)
        if held.decision and t is not None:
            self._send_transfer(t)
            if held.items:
                self._emit_handoffs(t, extract_handoff_items(held.items))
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
                         cancel_fn: Callable[[], None], ask: str = "") -> None:
        norm_remote = peer_key(remote)
        transport = "h3" if upload_id.startswith("h3-") else "https"
        with self._lock:
            t = self._transfers.get(ask)
            # "failed": an upload that broke off, and the sender tries again on the same yes
            if t is None or t.cancelled or t.state not in ("receiving", "failed"):
                t = Transfer(id=f"t{next(self._ids)}", direction="in", **self._sender_locked(norm_remote),
                             files=[], remote=norm_remote)
                self._add_transfer_locked(t)
            t.state, t.error, t.done_bytes = "receiving", "", 0
            t.awaiting_since = 0.0
            t.transport = transport
            t.cancel_fn = cancel_fn
            if total_hdr > 0 and (t.total_bytes == 0 or total_hdr > t.total_bytes):
                t.total_bytes = total_hdr
            self._upload_map[upload_id] = t.id
        self._send_transfer(t)

    def _sender_locked(self, norm_remote: str) -> dict:
        """What we call the sender at an address, and which of the peers it is."""
        for p in self._peers.values():
            if peer_key(p.ipv6) == norm_remote:
                return {"peer": p.as_dict()["name"], "peer_id": p.id}
        return {"peer": "Unknown device", "peer_id": ""}

    def _add_transfer_locked(self, t: Transfer) -> None:
        finished = [k for k, x in self._transfers.items() if x.finished]
        for k in finished[:max(0, len(finished) - KEEP_FINISHED + 1)]:
            del self._transfers[k]
        self._transfers[t.id] = t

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
        norm_remote = peer_key(remote)
        with self._lock:
            tid = self._upload_map.get(upload_id)
            t = self._transfers.get(tid) if tid else None
            if t is None:
                t = Transfer(id=f"t{next(self._ids)}", direction="in", **self._sender_locked(norm_remote),
                             files=[p.name for p in paths], state="receiving", remote=norm_remote)
                self._add_transfer_locked(t)
            elif paths:  # what came, which need not be what the request said
                t.files = sorted({p.relative_to(self.staging_dir.resolve()).parts[0] for p in paths})
            t.cancel_fn = None
        if t.has_link:
            self._emit_handoffs(t, _links_in(paths))
        if self.deliver is not None:
            self._save(t, lambda: self.deliver(list(paths), t))
            return
        t.paths = [str(p) for p in paths]
        if t.total_bytes == 0:
            t.total_bytes = sum(p.stat().st_size for p in paths if p.exists() and p.is_file())
        t.done_bytes = max(t.done_bytes, t.total_bytes)
        t.state = "done"
        self._send_transfer(t)

    def _emit_handoffs(self, t: Transfer, items: list[tuple[str, str]]) -> None:
        """Links and text for the desktop. A link opens by itself only if the user said yes to it, and
        to no more than one: a web page is not to appear because somebody nearby wants it to."""
        for kind, value in items:
            self._emit("handoff", {"sender": t.peer, "kind": kind, "value": value,
                                   "auto_open": kind == "url" and t.by_hand and len(items) == 1})

    def recover(self, files: Sequence[str], job: Callable[[], list[Path]]) -> str:
        """Files that a run before this one received but did not get to save: job() does it now."""
        with self._lock:
            t = Transfer(id=f"t{next(self._ids)}", direction="in", peer="an earlier transfer",
                         files=list(files), state="receiving")
            self._add_transfer_locked(t)
        self._send_transfer(t)
        self._save(t, job)
        return t.id

    def _save(self, t: Transfer, job: Callable[[], list[Path]]) -> None:
        """On a thread of its own, so that other uploads and HTTP/3 go on meanwhile."""
        def run() -> None:
            try:
                self._deliver_transfer(t, job)
            finally:
                self._saving.discard(threading.current_thread())
        thread = threading.Thread(target=run, name=f"awdl-deliver-{t.id}", daemon=True)
        self._saving.add(thread)
        thread.start()

    def _deliver_transfer(self, t: Transfer, job: Callable[[], list[Path]]) -> None:
        try:
            final = job()
        except Exception as exc:
            LOG.warning("Saving the files of %s failed: %s", t.id, exc)
            t.state, t.error = "failed", f"could not save the files: {exc}"
            self._send_transfer(t)
            return
        t.paths = [str(p) for p in final]
        t.done_bytes = max(t.done_bytes, t.total_bytes)
        t.state = "done"
        self._send_transfer(t)

    # ------------------------------------------------------------- browsing

    def browse(self, on: bool) -> None:
        """Look for nearby devices (reference counted: every True needs a False)."""
        with self._lock:
            self._browsers = max(0, self._browsers + (1 if on else -1))
            self._ble_advert_sync()
        self._send_state()

    def _ble_later(self, job: Callable[[], object]) -> None:
        def run() -> None:
            try:
                job()
            except Exception as exc:
                LOG.debug("Bluetooth: %s", exc)
        try:
            self._ble_jobs.submit(run)
        except RuntimeError:  # shutting down
            pass

    def _ble_advert_sync(self, refresh: bool = False) -> None:
        """Make the wake advertisement match what is wanted now: on while someone browses or sends."""
        if self.use_ble:
            self._ble_later(lambda: self._ble_advert_apply(refresh))

    def _ble_advert_apply(self, refresh: bool) -> None:
        """On the Bluetooth thread, the only one that touches _adv."""
        with self._lock:
            wanted = self.enabled and self._browsers > 0
        if self._adv is not None and (refresh or not wanted):
            adv, self._adv = self._adv, None
            adv.stop()
        if wanted and self._adv is None:
            adv = BlueZAdvertiser(adapter_index=self.hci)
            if adv.start(build_wake_payload(self.trust.contacts())):
                self._adv = adv

    def _on_mdns_peer(self, peer: SharePeer) -> None:
        if peer.instance_id == self.instance_id:
            return
        self._neighbor(peer.ipv6, register=False)
        qport = self._quic_port_of(peer.host_name)
        pid = peer_id(peer.instance_id)
        with self._lock:
            if not self.enabled:
                return
            known = self._peers.get(pid)
            if known is None:
                self._peers[pid] = Peer(id=pid, ipv6=peer.ipv6, port=peer.port,
                                        host=peer.host_name, flags=peer.flags, quic_port=qport)
                changed = True
            else:
                qport = qport or known.quic_port
                changed = (known.quic_port, known.host) != (qport, peer.host_name)
                if (known.ipv6, known.port) != (peer.ipv6, peer.port):
                    known.next_resolve_at, known.resolve_fails = 0.0, 0  # moved: worth asking again now
                known.ipv6, known.port, known.host = peer.ipv6, peer.port, peer.host_name
                known.flags, known.quic_port, known.last_seen = peer.flags, qport, time.monotonic()
        if changed:
            self._send_peers()

    def _on_mdns_peer_gone(self, instance_id: str) -> None:
        with self._lock:
            known = self._peers.pop(peer_id(instance_id), None)
        if known is not None:
            self._send_peers()

    def _quic_port_of(self, host: str) -> int:
        """The port a host takes HTTP/3 on, 0 if it has not said so."""
        mdns = self._mdns
        eps = mdns.asquic_endpoints(host) if mdns is not None and self.use_quic else []
        return eps[0][2] if eps else 0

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
                peer.name = shown_name(reply.get("ReceiverComputerName"), peer.name)
                peer.model = shown_name(reply.get("ReceiverModelName"), peer.model)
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
        paths = [Path(p) for p in paths]
        total = total_paths_size(paths)  # walks folders: not under the lock
        with self._lock:
            if not self.enabled:
                raise RuntimeError("AWDL is off")
            peer = self._peers.get(peer_id)
            if peer is None:
                raise UnknownPeer(peer_id)
            t = Transfer(id=f"t{next(self._ids)}", direction="out", peer=peer.as_dict()["name"], peer_id=peer.id,
                         files=list(names) if names else [p.name for p in paths],
                         total_bytes=total)
            self._add_transfer_locked(t)
            info = self._info
            self._browsers += 1  # keep the BLE wake and our queries going until it ends
            self._ble_advert_sync()
        self._send_transfer(t)
        threading.Thread(target=self._send_worker, args=(t, peer, info, paths, on_finished),
                         name=f"awdl-send-{t.id}", daemon=True).start()
        return t.id

    def _send_worker(self, t: Transfer, peer: Peer, info, paths: list[Path], on_finished) -> None:
        asked = False  # the person at the other end has the prompt: never bring up a second one
        last = 0.0

        def _asking(_reply: dict) -> None:
            nonlocal asked
            asked = True
            t.state = "waiting"
            self._send_transfer(t)

        def _progress(done: int, total: int) -> None:
            nonlocal last
            t.state = "sending"
            t.done_bytes = min(done, t.total_bytes) if t.total_bytes else done
            now = time.monotonic()
            if now - last > 0.25 or done >= total:
                last = now
                self._send_transfer(t)

        def _try(transport: str) -> None:
            args = dict(ipv6=peer.ipv6, ifindex=info.ifindex, sender_name=self.computer_name,
                        sender_model=self.model, sender_id=self.sender_id)
            if transport == "h3":
                client = make_quic_client(ShareClient, info.name)(
                    port=self._quic_port_of(peer.host) or peer.quic_port, timeout=5.0, **args)
            else:
                client = ShareClient(port=peer.port, **args)
            with self._lock:
                if t.cancelled:
                    raise ConnectionAbortedError("cancelled")
                t.client, t.transport = client, transport  # from here on cancel() ends it
            try:
                client.send_files(paths, on_asking=_asking, progress=_progress)
            finally:
                with self._lock:
                    t.client = None
                client.close()

        try:
            self._neighbor(peer.ipv6, register=False)
            # HTTPS first. It is the faster of the two (the kernel's TCP against QUIC in Python), and
            # an Apple device takes HTTP/3 only from devices it is paired with.
            stop, give_up = self._stop, time.monotonic() + REFUSED_FOR
            try:
                while True:
                    try:
                        _try("https")
                        break
                    except OSError as exc:
                        if (asked or t.cancelled or stop.is_set() or "Connection refused" not in str(exc)
                                or time.monotonic() >= give_up):
                            raise
                        LOG.info("%s takes no connections yet: trying again", t.peer)
                    mdns = self._mdns
                    if mdns is not None:
                        mdns.send_query()  # it may have moved to another port
                    stop.wait(REFUSED_AGAIN)
                    with self._lock:
                        peer = self._peers.get(peer.id, peer)  # a new entry if it left the list and came back
            except PermissionError:
                raise
            except Exception as exc:
                if (asked or t.cancelled or not self.use_quic or not quic_available()
                        or not (self._quic_port_of(peer.host) or peer.quic_port)):
                    raise
                LOG.info("HTTPS send %s to %s failed (%s); trying HTTP/3", t.id, t.peer, exc)
                try:
                    _try("h3")
                except PermissionError:
                    raise
                except Exception as h3_exc:
                    if asked or t.cancelled:
                        raise
                    LOG.info("HTTP/3 send %s to %s failed too: %s", t.id, t.peer, h3_exc)
                    raise exc from None
            t.state, t.done_bytes = "done", t.total_bytes
        except PermissionError:
            t.state = "cancelled" if t.cancelled else "declined"
        except Exception as exc:
            if t.cancelled:
                t.state = "cancelled"
            else:
                t.state, t.error = "failed", self._explain(exc, t, asked)
                LOG.warning("Send %s to %s failed: %s", t.id, t.peer, exc or exc.__class__.__name__)
        finally:
            self._send_transfer(t)
            self.browse(False)
            if on_finished is not None:
                try:
                    on_finished(t)
                except Exception as exc:
                    LOG.debug("send cleanup: %s", exc)

    @staticmethod
    def _explain(exc: Exception, t: Transfer, asked: bool) -> str:
        """A failed send, for the person who sent it."""
        text = str(exc) or exc.__class__.__name__
        if "Connection refused" in text:
            return "Peer refused connection (on iPhone/iPad, set AirDrop to 'Everyone for 10 Minutes')"
        if asked and t.state == "waiting" and isinstance(exc, TimeoutError):
            return f"{t.peer} did not answer the request"
        if not asked and text.startswith("TCP connect"):
            return f"Can’t reach {t.peer}: it may be asleep, locked or too far away"
        return text

    def _cancel_locked(self, t: Transfer) -> bool:
        """Stop a transfer; False if it is over already."""
        if t.finished:
            return False
        t.cancelled = True
        if t.client is not None:
            t.client.abort()
        elif t.cancel_fn is not None:
            try:
                t.cancel_fn()
            except Exception as exc:
                LOG.debug("cancel %s: %s", t.id, exc)
        elif t.awaiting_since:
            # Accepted, nothing sent yet: take the yes back
            self._uploads.revoke(t.remote, t.id)
            t.state = "cancelled"
            self._send_transfer(t)
        elif t.direction == "in":  # all here, and on its way to Downloads
            t.cancelled = False
            return False
        return True

    def cancel(self, transfer_id: str) -> bool:
        with self._lock:
            t = self._transfers.get(transfer_id)
            return t is not None and self._cancel_locked(t)

    def send_url(self, peer_id: str, url: str, title: str = "Link") -> str:
        """Send a URL as a .webloc bookmark over AWDL so Apple/Linux peers open it directly."""
        return self._send_made(peer_id, title, "Link", ".webloc", build_webloc_bytes(url))

    def send_text(self, peer_id: str, text: str, title: str = "Clipboard") -> str:
        """Send a UTF-8 text snippet (or URL if http/https) to a peer over AWDL."""
        stripped = text.strip()
        if stripped.startswith(("http://", "https://")) and "\n" not in stripped and " " not in stripped:
            return self.send_url(peer_id, stripped, title=title)
        return self._send_made(peer_id, title, "Clipboard", ".txt", text.encode("utf-8", "replace"))

    def _send_made(self, peer_id: str, title: str, fallback: str, suffix: str, data: bytes) -> str:
        """Send a file made here. The title comes from the caller: only its letters, digits and a few
        harmless signs go into the file name, as we run as root and must not be led elsewhere."""
        safe = "".join(c if c.isalnum() or c in " -_." else "_" for c in title).strip(" .")
        tmp = Path(tempfile.mkdtemp(prefix="aurora-awdl-made-"))

        def clean_up(_t: Optional[Transfer] = None) -> None:
            shutil.rmtree(tmp, ignore_errors=True)
        try:
            path = tmp / f"{safe[:48] or fallback}{suffix}"
            path.write_bytes(data)
            return self.send(peer_id, [path], names=[path.name], on_finished=clean_up)
        except BaseException:
            clean_up()
            raise

    def clear_finished(self) -> None:
        with self._lock:
            for tid in [k for k, t in self._transfers.items() if t.finished]:
                del self._transfers[tid]

    # ----------------------------------------------------------------- loop

    def _neighbor(self, ipv6: str, register: bool = False) -> None:
        info = self._info
        if not self.neighbors or info is None:
            return
        addr = ipv6.split("%", 1)[0].strip().lower()
        if not addr:
            return
        if not register:
            with self._lock:
                if addr in self._neigh_seeded:
                    return
                self._neigh_seeded.add(addr)
        res = _awdl.ensure_peer_neighbor(info.name, ipv6, register=register)
        if res is None and not register:
            with self._lock:
                self._neigh_seeded.discard(addr)

    def _on_peer_addr(self, remote_ip: str) -> None:
        if self.neighbors and self._info is not None:
            threading.Thread(target=self._neighbor, args=(remote_ip, False), daemon=True).start()

    def _loop(self, stop: threading.Event) -> None:
        self._last_query = self._last_poll = 0.0
        self._last_link_check = time.monotonic()
        while not stop.wait(0.5):
            try:
                self._tick()
            except Exception:  # one bad turn must not leave AWDL without its loop
                LOG.exception("AWDL loop")

    def _tick(self) -> None:
        now = time.monotonic()
        lost: list[Transfer] = []
        with self._lock:
            if not self.enabled:
                return
            time_is_up = self._time_is_up_locked()
            watch = self._session_watch
            browsing = self._browsers > 0
            busy = any(t.state in ("sending", "receiving") and not t.awaiting_since
                       for t in self._transfers.values())
            mdns = self._mdns
            gone = [k for k, p in self._peers.items() if now - p.last_seen > PEER_TTL]
            for k in gone:
                del self._peers[k]
            to_resolve = [k for k, p in self._peers.items()
                          if not p.resolved and k not in self._resolving and now >= p.next_resolve_at]
            self._resolving.update(to_resolve)
            for t in self._transfers.values():
                if (t.state == "receiving" and t.awaiting_since
                        and now - t.awaiting_since > UploadGrants.TTL):
                    t.state, t.error = "failed", "The sender never sent the files"
                    lost.append(t)
        for t in lost:
            self._send_transfer(t)
        if time_is_up:
            self._send_state()
        if gone:
            self._send_peers()
        if now - self._last_link_check >= LINK_CHECK:
            self._last_link_check = now
            self._watch_link()
        # Each of these files is read under the lock the driver moves frames with
        if now - self._last_poll >= (3.0 if busy else 1.0):
            self._last_poll = now
            if watch is not None:
                watch.poll()
            if self.neighbors:
                self._seed_link_peers()
        if browsing and mdns is not None and now - self._last_query >= (3.0 if busy else 1.0):
            self._last_query = now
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
                        p.quic_port = self._quic_port_of(p.host)
                        q_changed = q_changed or bool(p.quic_port)
            if q_changed:
                self._send_peers()
        for k in to_resolve:
            threading.Thread(target=self._resolve, args=(k,), name=f"awdl-discover-{k}", daemon=True).start()

    def _seed_link_peers(self) -> None:
        """A permanent neighbour entry for every device the driver hears."""
        new_link_peer = False
        for mac in _awdl.read_awdl_link_peers():
            if mac not in self._seeded:
                self._seeded.add(mac)
                new_link_peer = True
                self._neighbor(_awdl.mac_to_eui64_link_local(mac), register=False)
        if new_link_peer and self.receive_until is not None:
            self._trigger_wake_announce()


def _is_link(f: dict) -> bool:
    """A file of an /Ask that is a link (what a Mac or we make of one)."""
    return (str(f.get("FileName") or "").lower().endswith(".webloc")
            or str(f.get("FileType") or "") == "com.apple.web-internet-location")


def _links_in(paths: Sequence[Path]) -> list[tuple[str, str]]:
    out = []
    for p in paths:
        if p.suffix.lower() == ".webloc" and p.is_file():
            try:
                url = parse_webloc_bytes(p.read_bytes()) if p.stat().st_size <= MAX_WEBLOC else None
            except Exception as exc:  # the sender's file: it can hold anything
                LOG.debug("%s: %s", p.name, exc)
                url = None
            if url:
                out.append(("url", url))
    return out


def _boottime() -> float:
    """Seconds that go on while the computer sleeps: ten minutes must be over the next morning."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def _boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return ""
