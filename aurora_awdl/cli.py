# SPDX-License-Identifier: GPL-2.0-only
"""Command-line interface for aurora-awdl."""

from __future__ import annotations

import argparse
import faulthandler
import getpass
import hashlib
import http.client
import logging
import os
from pathlib import Path
import secrets
import signal
import socket
import queue
import sys
import threading
import time
from types import SimpleNamespace
import uuid
from typing import Optional

from .awdl import (
    bring_interface_down,
    build_share_service_tlvs,
    clear_awdl_service_tlvs,
    ensure_interface_up,
    SessionWatch,
    quiet_start,
    ensure_peer_neighbor,
    get_interface_info,
    mac_to_eui64_link_local,
    no_service,
    Problem,
    read_awdl_link_peers,
    read_awdl_service_peers,
    read_awdl_status,
    set_awdl_arpa,
    set_awdl_service_tlvs,
)
from .ble import BlueZAdvertiser, BlueZWakeListener, build_wake_payload
from .http_proto import ShareClient, ShareServer, IncomingOffer
from .mdns import DEFAULT_SHARE_FLAGS, SharePeer, LinkLocalMdns
from .trust import own_sender_id

LOG = logging.getLogger("aurora-awdl")
SERVICE_FIND_SECONDS = 20.0  # a phone has to be woken over Bluetooth first


class BackgroundOnce:
    """Runs fn(key) on one worker thread, at most once per key within min_interval seconds."""

    def __init__(self, fn, min_interval: float = 10.0) -> None:
        self.fn = fn
        self.min_interval = min_interval
        self._last: dict[str, float] = {}
        self._q: "queue.Queue[Optional[str]]" = queue.Queue()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._run, name="peer-hook", daemon=True)
        self._thread.start()

    def submit(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            last = self._last.get(key)
            if last is not None and now - last < self.min_interval:
                return False
            self._last[key] = now
        self._q.put(key)
        return True

    def _run(self) -> None:
        while True:
            key = self._q.get()
            if key is None:
                return
            t0 = time.monotonic()
            try:
                self.fn(key)
            except Exception as exc:
                LOG.debug("background hook for %s failed: %s", key, exc)
            took = time.monotonic() - t0
            if took > 1.0:
                LOG.warning("peer registration for %s took %.1f s", key, took)

    def stop(self) -> None:
        self._q.put(None)
        self._thread.join(timeout=2.0)


def _prompt_accept(offer: IncomingOffer) -> bool:
    names = ", ".join(f.get("FileName", "?") for f in offer.files)
    if not names and offer.items:
        names = f"{len(offer.items)} item(s)"
    names = names or "(empty)"
    if not sys.stdin.isatty():
        LOG.info("Incoming offer from %s (%s): %s -> auto-declined (non-interactive)",
                 offer.sender_name, offer.sender_model, names)
        return False
    reply = input(
        f"Accept AWDL from {offer.sender_name} ({offer.sender_model}): {names}? [y/N] "
    ).strip().lower()
    return reply in ("y", "yes")


def cmd_doctor(args: argparse.Namespace) -> int:
    from . import doctor
    findings = doctor.examine(args.interface)
    print(doctor.report(findings))
    return 1 if any(f.state == doctor.BAD for f in findings) else 0


def _by_service(args: argparse.Namespace):
    """The running service for this command, or None: do it ourselves, as root.

    Options that only make sense without the service say so, and so does --direct."""
    if args.direct or args.interface != "awdl0" or any(getattr(args, k) != v for k, v in args.direct_options.items()):
        return None
    try:
        from .service_cli import Service
    except (ImportError, ValueError):  # no PyGObject
        return None
    svc = Service.running()
    if svc is None and os.geteuid() != 0:
        raise Problem(no_service(args.interface))
    return svc


def cmd_switch(args: argparse.Namespace) -> int:
    from .service_cli import Service, switch
    svc = Service.running()
    if svc is None:
        raise Problem(no_service(args.interface))
    print(switch(svc, args.command == "on"))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    info = get_interface_info(args.interface)
    if not info:
        print(f"{args.interface}: not found. {no_service(args.interface)}")
        return 1
    print(f"interface: {info.name} (ifindex={info.ifindex})")
    print(f"state:     {'up' if info.is_up else 'down'}")
    print(f"mac:       {info.mac}")
    print(f"ipv6:      {info.ipv6_link_local}")
    try:
        from .service_cli import Service, summary
        svc = Service.running()
        print("service:   " + (summary(svc.call("GetState")) if svc else "not running"))
    except (ImportError, ValueError):  # no PyGObject
        pass
    drv_status = read_awdl_status()
    if drv_status:
        print("driver:")
        for line in drv_status.splitlines():
            print(f"  {line}")
    return 0


def boot_instance_id(host_label: str, boot_id_path: str = "/proc/sys/kernel/random/boot_id") -> str:
    """A 12-hex AWDL instance ID that stays the same for this boot.

    A new random ID per receiver start made the iPhone list this machine twice
    (2026-11-27: the old entry stays cached next to the new one). Keyed on the
    boot ID, so every user and restart of the receiver uses the same one, and a
    reboot changes it (no identifier that tracks the machine across boots).
    """
    try:
        boot = Path(boot_id_path).read_text().strip()
    except OSError:
        return secrets.token_hex(6)
    return hashlib.sha256(f"aurora-awdl\0{boot}\0{host_label}".encode()).hexdigest()[:12]


def host_label_for(arg: Optional[str], computer_name: str) -> str:
    """The DNS label of our host name (SRV target, AAAA, the AWDL arpa TLV).

    The computer name by default. "random" gives a new UUID for this run, as the Apple peers
    on AWDL use (a Mac's SRV target changes between its AWDL sessions; seen in captures); the
    name shown to the other side comes from /Discover, not from this label.
    """
    if arg == "random":
        return str(uuid.uuid4())
    if arg:
        return arg
    return computer_name.replace(" ", "-")


def cmd_receive(args: argparse.Namespace) -> int:
    # Peers answered the sessions that began with nothing published, and mostly not the
    # ones that began with our services in them (J815 runs 20261128-101959, -104531)
    quiet_start(args.interface, args.quiet_start)
    info = ensure_interface_up(args.interface)
    if not info:
        LOG.error("AWDL interface %s is not available", args.interface)
        return 1

    receive_dir = Path(args.dir).expanduser()
    receive_dir.mkdir(parents=True, exist_ok=True)
    cert_dir = Path(args.cert_dir).expanduser() if args.cert_dir else (
        Path.home() / ".config" / "aurora-awdl" / "tls"
    )
    computer_name = args.name or socket.gethostname()
    host_label = host_label_for(args.host_label, computer_name)
    instance_id = args.instance_id or boot_instance_id(computer_name.replace(" ", "-"))
    set_awdl_arpa(host_label)

    def ask_cb(offer: IncomingOffer) -> bool:
        if args.auto_accept:
            LOG.info("Auto-accepting transfer from %s (%d file(s), %d item(s))",
                     offer.sender_name, len(offer.files), len(offer.items))
            return True
        return _prompt_accept(offer)

    def _on_peer(peer: SharePeer) -> None:
        ensure_peer_neighbor(info.name, peer.ipv6)

    # Off the request thread: the driver write waits on its lock, and the body must be read
    # whatever it does (each POST used to call it before its body was read)
    peer_hook = BackgroundOnce(lambda ip: ensure_peer_neighbor(info.name, ip), min_interval=10.0)

    def _on_peer_addr(remote_ip: str) -> None:
        peer_hook.submit(remote_ip)

    server = ShareServer(
        bind_ipv6=info.ipv6_link_local,
        port=args.port,
        ifindex=info.ifindex,
        receive_dir=receive_dir,
        computer_name=computer_name,
        model_name=args.model,
        ask_callback=ask_cb,
        on_peer_addr=_on_peer_addr,
        cert_dir=cert_dir,
        keep_failed_dir=Path(args.keep_failed).expanduser() if args.keep_failed else None,
    )
    server.start()
    quic_server = None
    quic_instance = None
    want_quic = args.quic and not args.no_quic
    if want_quic:
        from .quic import ShareQuicServer, quic_available
        if not quic_available():
            if args.quic_explicit:
                LOG.error("--quic needs aioquic (not importable); receiving over HTTPS only")
            else:
                LOG.debug("aioquic not importable; receiving over HTTPS only")
        else:
            quic_instance = args.quic_instance or str(uuid.uuid4()).upper()
            ctx = SimpleNamespace(computer_name=computer_name, model_name=args.model,
                                  receive_dir=receive_dir, ask_callback=ask_cb, on_received=None,
                                  uploads=server.uploads,
                                  keep_failed_dir=Path(args.keep_failed).expanduser() if args.keep_failed else None)
            try:
                quic_server = ShareQuicServer(
                    info.ipv6_link_local, info.name, args.quic_port, server.cert_path, server.key_path, ctx,
                    log_dir=Path(args.quic_log_dir).expanduser() if args.quic_log_dir else None)
                quic_server.start()
                LOG.info("HTTP/3 (QUIC) receiver on UDP port %d as %s._asquic._udp",
                         quic_server.actual_port, quic_instance)
            except Exception as exc:
                LOG.error("HTTP/3 receiver did not start: %s", exc)
                quic_server, quic_instance = None, None
    svc_tlvs = b""
    try:
        if args.no_service_tlvs:
            raise ValueError("--no-service-tlvs: mDNS only")
        svc_tlvs = build_share_service_tlvs(
            instance_id=instance_id,
            host_label=host_label,
            port=server.actual_port,
            flags=args.flags,
            quic_instance=quic_instance if args.quic_tlv else None,
        )
        set_awdl_service_tlvs(svc_tlvs)
    except ValueError as exc:
        (LOG.info if args.no_service_tlvs else LOG.debug)("Skipping AWDL service TLVs: %s", exc)
    mdns = LinkLocalMdns(
        ifname=info.name,
        instance_id=instance_id,
        host_label=host_label,
        ipv6=info.ipv6_link_local,
        port=server.actual_port,
        flags=args.flags,
        on_peer=_on_peer,
        # Every sender on the link gets a neighbor entry before its first SYN (no PEER_ADD: the
        # one unicast ring stays with whoever transfers)
        on_source=lambda ip: ensure_peer_neighbor(info.name, ip, register=False),
        quic_instance=quic_instance,
        quic_port=quic_server.actual_port if quic_server else 0,
    )
    mdns.start()

    wake_listener = BlueZWakeListener(
        adapter_index=args.hci,
        on_wake=lambda _payload: mdns.announce_burst(count=3, interval=0.2),
    )
    if not args.no_ble:
        wake_listener.start()

    stop = False

    def _handle_sig(_signum, _frame) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)
    # `kill -USR1` writes every thread's stack to stderr (the kit does before it stops a receiver
    # that still has a connection open)
    faulthandler.register(signal.SIGUSR1, all_threads=True)
    LOG.info(
        "Listening on [%s%%%s]:%d as %s (host %s.local, id=%s, flags=%#x), saving to %s",
        info.ipv6_link_local,
        info.name,
        server.actual_port,
        computer_name,
        host_label,
        instance_id,
        args.flags,
        receive_dir,
    )
    # Every AWDL peer the driver hears gets its neighbor entry at once: a Mac connects to us within
    # a second of seeing our services and never answers our solicitations, and on_source fires
    # only after its first mDNS frame (its SYNs waited over 6 s in 20261128-094944).
    seeded: set[str] = set()

    def _republish() -> None:
        if svc_tlvs:
            set_awdl_service_tlvs(svc_tlvs)
        seeded.clear()  # peers come back on new addresses
        mdns.announce_burst(count=3, interval=0.2)

    session_watch = SessionWatch(clear_awdl_service_tlvs, _republish, quiet=args.quiet_start)
    try:
        while not stop:
            session_watch.poll()
            for mac in read_awdl_link_peers():
                if mac not in seeded:
                    seeded.add(mac)
                    ensure_peer_neighbor(info.name, mac_to_eui64_link_local(mac), mac=mac, register=False)
            time.sleep(0.5)
    finally:
        peer_hook.stop()
        if quic_server is not None:
            quic_server.stop()
        clear_awdl_service_tlvs()
        wake_listener.stop()
        mdns.stop()
        server.stop()
        if args.down_on_exit:
            bring_interface_down(info.name)
    return 0


def _merge_discovered_peers(ifname: str, mdns_peers: list[SharePeer]) -> list[SharePeer]:
    merged: dict[str, SharePeer] = {p.instance_id: p for p in mdns_peers}
    for peer in read_awdl_service_peers(ifname=ifname):
        if peer.instance_id not in merged:
            ensure_peer_neighbor(ifname, peer.ipv6)
            merged[peer.instance_id] = peer
    return list(merged.values())


def cmd_discover(args: argparse.Namespace) -> int:
    svc = _by_service(args)
    if svc is not None:
        from .service_cli import discover
        return discover(svc, args.timeout)
    info = ensure_interface_up(args.interface)
    if not info:
        LOG.error("AWDL interface %s is not available", args.interface)
        return 1

    set_awdl_arpa(socket.gethostname())
    ble = BlueZAdvertiser(adapter_index=args.hci)
    if not args.no_ble:
        ble.start(build_wake_payload(args.contacts or ()))

    mdns = LinkLocalMdns(
        ifname=info.name,
        on_peer=lambda peer: ensure_peer_neighbor(info.name, peer.ipv6),
        on_source=lambda ip: ensure_peer_neighbor(info.name, ip, register=False),
    )
    mdns.start()
    try:
        deadline = time.monotonic() + (10.0 if args.timeout is None else args.timeout)
        while time.monotonic() < deadline:
            mdns.send_query()
            time.sleep(1.0)
        peers = _merge_discovered_peers(info.name, mdns.peers())
    finally:
        mdns.stop()
        ble.stop()

    if not peers:
        print("No AWDL peers discovered.")
        return 0
    for idx, peer in enumerate(peers, 1):
        print(f"[{idx}] id={peer.instance_id} host={peer.host_name} addr=[{peer.ipv6}%{peer.ifname}]:{peer.port} flags=0x{peer.flags:x}")
    return 0


def _flagged_first(peers: list) -> list:
    """Peers that advertise AWDL flags before those with an empty TXT (seen on devices that never answered)."""
    return sorted(peers, key=lambda p: p.flags == 0)


def _pick_by_model(info, peers, want: str, sender_name: str, model: str, window: float = 30.0,
                   refresh=None):
    """The first discovered peer whose /Discover reply names `want` (e.g. "iPhone").

    One short /Discover per peer in turn, round after round until `window` s have passed: a phone
    just woken over BLE can take a while to answer on AWDL, and it need not be the first peer.
    `refresh` (optional) returns the peers discovered so far: each round adds the new ones, so a
    phone that shows up after the first one does not wait behind it. Peers with AWDL flags go
    first. `want` is matched against the model and the computer name: an iPhone's reply carries
    only ReceiverComputerName and IsAirDropable, no model. A peer that
    answered is not asked again; one that says it cannot take files now is skipped.
    """
    for peer in peers:
        LOG.info("peer %s: host %s port %d flags 0x%x", peer.instance_id, peer.host_name,
                 peer.port, peer.flags)
    pending = _flagged_first(peers)
    seen = {p.instance_id for p in peers}
    answered: list = []
    deadline = time.monotonic() + window
    attempt = 0
    while time.monotonic() < deadline:
        if refresh is not None:
            new = [p for p in refresh() if p.instance_id not in seen]
            for peer in new:
                seen.add(peer.instance_id)
                LOG.info("peer %s: host %s port %d flags 0x%x (found while trying the others)",
                         peer.instance_id, peer.host_name, peer.port, peer.flags)
            pending = _flagged_first(pending + new)
        if not pending:
            if refresh is None:
                break
            time.sleep(0.5)
            continue
        attempt += 1
        for peer in list(pending):
            if time.monotonic() >= deadline:
                break
            ensure_peer_neighbor(info.name, peer.ipv6)
            client = ShareClient(ipv6=peer.ipv6, port=peer.port, ifindex=info.ifindex,
                                   sender_name=sender_name, sender_model=model, timeout=5.0)
            try:
                reply = client.discover()
            except Exception as exc:
                LOG.info("peer %s: /Discover attempt %d failed: %s", peer.instance_id, attempt, exc)
                continue
            finally:
                client.close()
            pending.remove(peer)
            if not _discover_matches(reply, want, answered):
                LOG.info("peer %s: /Discover model %r, not a match", peer.instance_id,
                         reply.get("ReceiverModelName"))
                continue
            return peer
        time.sleep(0.5)
    if answered:
        LOG.error("Peers that answered /Discover: %s", ", ".join(answered))
    return None


def _discover_matches(reply: dict, want: str, answered: list) -> bool:
    """Whether a /Discover reply names `want` in its model or computer name and takes files."""
    model = str(reply.get("ReceiverModelName") or "")
    name = str(reply.get("ReceiverComputerName") or "")
    takes_files = reply.get("IsAirDropable", True) is not False
    answered.append(f"{name or '?'} ({model or 'no model'}{'' if takes_files else ', not taking files'})")
    return takes_files and want.lower() in f"{model} {name}".lower()


def cmd_send(args: argparse.Namespace) -> int:
    paths = [Path(p) for p in args.files]
    if (args.text is None) == (not paths):
        raise Problem("Give files or folders to send, or --text")
    svc = _by_service(args)
    if svc is not None:
        from .service_cli import send
        text = sys.stdin.read() if args.text == "-" else args.text
        return send(svc, paths, text, args.to or "", SERVICE_FIND_SECONDS if args.timeout is None else args.timeout)
    if args.text is not None:
        raise Problem("--text needs the service (aurora-awdld)")
    args.timeout = 8.0 if args.timeout is None else args.timeout
    args.to_model = args.to_model or args.to
    for p in paths:
        if not p.exists():
            LOG.error("File not found: %s", p)
            return 1

    info = ensure_interface_up(args.interface)
    if not info:
        LOG.error("AWDL interface %s is not available", args.interface)
        return 1

    sender_name = args.name or socket.gethostname()
    set_awdl_arpa(host_label_for(args.host_label, sender_name))

    if args.peer_ip:
        target_ip = args.peer_ip
        target_port = args.peer_port
        ensure_peer_neighbor(info.name, target_ip)
        return _send_to(args, info, paths, sender_name, target_ip, target_port)

    # The BLE wake and our mDNS stay up until the transfer ends: a Mac sending keeps
    # advertising through the whole connection (seen in captures); a phone that stops seeing the wake can drop
    # its AWDL presence while we connect.
    ble = BlueZAdvertiser(adapter_index=args.hci)
    if not args.no_ble:
        ble.start(build_wake_payload(args.contacts or ()))
    mdns = LinkLocalMdns(
        ifname=info.name,
        on_peer=lambda peer: ensure_peer_neighbor(info.name, peer.ipv6),
        on_source=lambda ip: ensure_peer_neighbor(info.name, ip, register=False),
    )
    mdns.start()
    try:
        deadline = time.monotonic() + args.timeout
        peers = []
        while time.monotonic() < deadline:
            mdns.send_query()
            peers = _merge_discovered_peers(info.name, mdns.peers())
            if peers and not args.to_model:  # with --to-model, collect every peer first
                break
            time.sleep(0.8)
        if not peers:
            LOG.error("No AWDL peers found on %s within %.1fs", args.interface, args.timeout)
            return 1
        peer = peers[0]
        if args.to_model:
            def _refresh() -> list:
                mdns.send_query()
                return _merge_discovered_peers(info.name, mdns.peers())

            peer = _pick_by_model(info, peers, args.to_model, sender_name, args.model,
                                  refresh=_refresh)
            if peer is None:
                LOG.error("No peer answered /Discover with a model or name containing %r", args.to_model)
                return 1
        if args.peer_id:
            matched = [p for p in peers if p.instance_id == args.peer_id]
            if not matched:
                LOG.error("Peer %s not found", args.peer_id)
                return 1
            peer = matched[0]
        ensure_peer_neighbor(info.name, peer.ipv6)
        if args.transport != "quic":
            asked: list[dict] = []
            try:
                return _send_to(args, info, paths, sender_name, peer.ipv6, peer.port, on_asking=asked.append)
            except (OSError, http.client.HTTPException) as exc:
                # Not once they have been asked: that would bring up a second prompt
                quic_port = 0
                if args.transport == "auto" and not asked:
                    quic_port = _find_asquic_port(mdns, peer, 3.0)
                if not quic_port:
                    raise
                LOG.warning("HTTPS send failed (%s); trying HTTP/3", exc)
        else:
            quic_port = _find_asquic_port(mdns, peer, args.timeout)
            if not quic_port:
                LOG.error("%s advertises no _asquic._udp service on host %s", peer.instance_id,
                          peer.host_name)
                return 1
        return _send_to(args, info, paths, sender_name, peer.ipv6, quic_port, quic=True)
    finally:
        mdns.stop()
        ble.stop()


def _find_asquic_port(mdns: LinkLocalMdns, peer: SharePeer, timeout: float) -> int:
    """The UDP port of the peer's _asquic._udp service: the one on its _airdrop SRV host."""
    deadline = time.monotonic() + max(2.0, timeout)
    while time.monotonic() < deadline:
        found = mdns.asquic_endpoints(peer.host_name)
        if found:
            inst, host, port = found[0]
            LOG.info("%s: _asquic._udp %s on %s port %d", peer.instance_id, inst, host, port)
            return port
        mdns.send_query("_asquic._udp.local.")
        time.sleep(0.8)
    LOG.info("%s: no _asquic._udp service heard (all: %s)", peer.instance_id, mdns.asquic_endpoints())
    return 0


def _send_to(args, info, paths, sender_name: str, target_ip: str, target_port: int,
             quic: bool = False, on_asking=None) -> int:
    cls = ShareClient
    if quic:
        from .quic import make_quic_client
        cls = make_quic_client(ShareClient, info.name)
        LOG.info("Sending over HTTP/3 to [%s]:%d", target_ip, target_port)
    client = cls(
        ipv6=target_ip,
        port=target_port,
        ifindex=info.ifindex,
        sender_name=sender_name,
        sender_model=args.model,
        sender_id=own_sender_id(),
    )
    try:
        receiver = client.send_files(paths, args.upload_format, on_asking=on_asking)
    finally:
        client.close()
    LOG.info(
        "Transfer complete to %s (%s)",
        receiver.get("ReceiverComputerName", target_ip),
        receiver.get("ReceiverModelName", "peer"),
    )
    return 0


def cmd_airplay(args: argparse.Namespace) -> int:
    from .airplay import (
        AirPlayClient,
        AirPlayReceiver,
        cast_media_to_target,
        discover_airplay_targets,
    )

    if args.airplay_cmd == "discover":
        targets = discover_airplay_targets(
            ifname=args.interface, timeout=args.timeout, include_lan=not args.awdl_only,
        )
        if not targets:
            print("No AirPlay targets discovered.")
            return 0
        for idx, t in enumerate(targets, 1):
            print(f"[{idx}] {t.name} ({t.model or 'AirPlay'}) addr={t.display_addr()} "
                  f"iface={t.ifname or '?'} id={t.device_id or '-'}")
        return 0

    if args.airplay_cmd == "info":
        host, port, ifname = _parse_target_spec(args.target, default_port=7000, default_ifname=args.interface)
        client = AirPlayClient(host, port, ifname=ifname)
        try:
            info = client.server_info()
        finally:
            client.close()
        for k, v in sorted(info.items()):
            print(f"{k}: {v}")
        return 0

    if args.airplay_cmd == "send":
        targets = discover_airplay_targets(
            ifname=args.interface, timeout=args.timeout, include_lan=not args.awdl_only,
        )
        target = None
        if args.target:
            want = args.target.lower()
            for t in targets:
                if want in t.name.lower() or want == t.ipv4 or want == t.ipv6:
                    target = t
                    break
            if target is None and (":" in args.target or "." in args.target):
                from .airplay import AirPlayTarget
                host, port, ifname = _parse_target_spec(args.target, 7000, args.interface)
                target = AirPlayTarget(
                    name=host, host=host, port=port,
                    ipv6=host if ":" in host else "",
                    ipv4="" if ":" in host else host,
                    ifname=ifname,
                )
        elif targets:
            target = targets[0]
        if target is None:
            LOG.error("AirPlay target %r not found", args.target or "(any)")
            return 1
        status = cast_media_to_target(target, args.media, wait_seconds=args.wait)
        print(f"Cast to {target.name} ({target.display_addr()}): HTTP {status}")
        return 0

    if args.airplay_cmd == "receive":
        recv = AirPlayReceiver(
            ifname=args.interface,
            name=args.name,
            port=args.port,
            save_dir=Path(args.dir).expanduser(),
            hci=args.hci,
            ble=not args.no_ble,
        )
        recv.start()
        stop = False

        def _sig(_s, _f) -> None:
            nonlocal stop
            stop = True

        signal.signal(signal.SIGINT, _sig)
        signal.signal(signal.SIGTERM, _sig)
        try:
            while not stop:
                time.sleep(0.5)
        finally:
            recv.stop()
        return 0
    return 2


def _parse_target_spec(spec: str, default_port: int, default_ifname: str) -> tuple[str, int, str]:
    if spec.startswith("["):
        host_part, _, rest = spec[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else default_port
        host, _, zone = host_part.partition("%")
        return host, port, zone or default_ifname
    if spec.count(":") == 1:
        host, port_s = spec.split(":", 1)
        return host, int(port_s), ""
    if ":" in spec:
        host, _, zone = spec.partition("%")
        return host, default_port, zone or default_ifname
    return spec, default_port, ""


def cmd_handoff(args: argparse.Namespace) -> int:
    from .continuity import ContinuityMonitor, HandoffPeerService, push_url_over_awdl

    if args.handoff_cmd == "scan":
        def _on_ev(ev) -> None:
            print(f"[{time.strftime('%H:%M:%S')}] BLE {ev.kind} (0x{ev.tlv_type:02x}): {ev.summary}",
                  flush=True)

        mon = ContinuityMonitor(adapter_index=args.hci, on_event=_on_ev)
        if not mon.start():
            LOG.error("BLE Continuity monitor could not start (need btmon + BlueZ)")
            return 1
        stop = False

        def _sig(_s, _f) -> None:
            nonlocal stop
            stop = True

        signal.signal(signal.SIGINT, _sig)
        signal.signal(signal.SIGTERM, _sig)
        end = time.monotonic() + args.timeout if args.timeout > 0 else 0.0
        try:
            while not stop and (end == 0.0 or time.monotonic() < end):
                time.sleep(0.25)
        finally:
            mon.stop()
        return 0

    if args.handoff_cmd == "push-url":
        info = ensure_interface_up(args.interface)
        if not info:
            LOG.error("AWDL interface %s is not available", args.interface)
            return 1
        sender_name = args.name or socket.gethostname()
        ble = BlueZAdvertiser(adapter_index=args.hci)
        if not args.no_ble:
            ble.start(build_wake_payload(()))
        mdns = LinkLocalMdns(
            ifname=info.name,
            on_peer=lambda peer: ensure_peer_neighbor(info.name, peer.ipv6),
            on_source=lambda ip: ensure_peer_neighbor(info.name, ip, register=False),
        )
        mdns.start()
        try:
            deadline = time.monotonic() + args.timeout
            peers = []
            while time.monotonic() < deadline:
                mdns.send_query()
                peers = _merge_discovered_peers(info.name, mdns.peers())
                if peers and not args.to_model:
                    break
                time.sleep(0.8)
            if not peers:
                LOG.error("No AWDL peers found on %s", args.interface)
                return 1
            peer = peers[0]
            if args.to_model:
                peer = _pick_by_model(info, peers, args.to_model, sender_name, "MacBookAir")
                if peer is None:
                    LOG.error("No peer matching %r found", args.to_model)
                    return 1
            ensure_peer_neighbor(info.name, peer.ipv6)
            client = ShareClient(ipv6=peer.ipv6, port=peer.port, ifindex=info.ifindex,
                                 sender_name=sender_name, sender_model="MacBookAir")
            try:
                reply = push_url_over_awdl(client, args.url, title=args.title)
            finally:
                client.close()
            print(f"Sent URL to {reply.get('ReceiverComputerName', peer.ipv6)}")
            return 0
        finally:
            mdns.stop()
            ble.stop()

    if args.handoff_cmd == "daemon":
        passphrase = args.passphrase or os.environ.get("AURORA_AWDL_PASSPHRASE", "")
        if not passphrase and sys.stdin.isatty():
            passphrase = getpass.getpass("Passphrase (the same on both computers): ")
        if not passphrase:
            raise Problem("handoff daemon needs a passphrase, the same on both computers: everything you copy "
                          "goes to the computers that know it.\nSet AURORA_AWDL_PASSPHRASE, or use --passphrase.")
        svc = HandoffPeerService(
            ifname=args.interface,
            name=args.name,
            port=args.port,
            passphrase=passphrase,
            poll_clipboard=not args.no_clipboard,
        )
        svc.start()
        stop = False

        def _sig(_s, _f) -> None:
            nonlocal stop
            stop = True

        signal.signal(signal.SIGINT, _sig)
        signal.signal(signal.SIGTERM, _sig)
        try:
            while not stop:
                time.sleep(0.5)
        finally:
            svc.stop()
        return 0
    return 2


def _clipboard_pair(folder: Path) -> int:
    from .clipshare import ClipShare

    asked: queue.SimpleQueue = queue.SimpleQueue()
    share = ClipShare(folder, None, folder / "pasted")
    share.on_pair = lambda name, _kind, code: asked.put((name, code))
    share.on_pair_end = lambda dev, why: asked.put((dev, why))
    share.start()
    try:
        share.open_pairing()
        print("Waiting for the Mac. Run there: python3 ~/.local/share/aurora-clip/mac/aurora-clip.py pair\n"
              "(or, to install the helper, the command in the README)")
        name, code = asked.get()
        if name is None:
            print(code)
            return 1
        same = input(f"Does “{name}” show {code[:3]} {code[3:]}? [y/N] ").strip().lower() in ("y", "yes")
        share.answer(same)
        dev, why = asked.get()
        print(f"Paired with {dev['name']}. Restart the AWDL app if it is running." if dev else why)
        return 0 if dev else 1
    except KeyboardInterrupt:
        return 1
    finally:
        share.stop()


def cmd_clipboard(args: argparse.Namespace) -> int:
    from . import appleclip
    from .clipboard import ClipboardService, LockWatch, Settings, config_dir
    from .clippair import Devices

    folder, paired = config_dir() / "apple", config_dir() / "paired"
    if args.clipboard_cmd == "import":
        what = appleclip.import_identity(args.folder, folder)
        print(f"Imported: {what} from your devices can be pasted here. Restart the AWDL app if it is running.")
        return 0
    if args.clipboard_cmd == "forget":
        appleclip.forget_identity(folder)
        print("Removed. Restart the AWDL app if it is running.")
        return 0
    if args.clipboard_cmd == "status":
        setup = appleclip.look_up_setup(folder)
        print(f"Shared clipboard: {'on' if Settings(config_dir() / 'settings.json')['on'] else 'off'}")
        print(f"Apple account: {setup.error or setup.warning or 'text, pictures and files'}")
        for d in Devices(paired / "devices.json").all():
            print(f"Paired: {d['name']} ({d['id'][:16]})")
        return 0
    if args.clipboard_cmd == "unpair":
        devs = Devices(paired / "devices.json")
        hits = [d for d in devs.all() if args.device in (d["name"], d["id"][:16], d["id"])]
        for d in hits:
            devs.remove(d["id"])
            print(f"Removed {d['name']}")
        return 0 if hits else 1
    if args.clipboard_cmd == "pair":
        return _clipboard_pair(paired)

    from gi.repository import GLib
    loop = GLib.MainLoop()
    service = ClipboardService(on_copy=lambda who, what: LOG.info("copied on %s: %s", who or "a device", what),
                               on_notice=LOG.warning, on_state=lambda: LOG.info("%s", service.state()["status"]))
    watch = LockWatch(service.pause)
    for sig in (signal.SIGINT, signal.SIGTERM):
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, sig, lambda *_: (loop.quit(), False)[1])
    service.start()
    watch.start()
    try:
        loop.run()
    finally:
        watch.stop()
        service.stop()
    return 0


def cmd_display(args: argparse.Namespace) -> int:
    from .sidecar import DisplayServer, discover_companions

    if args.display_cmd == "discover":
        devs = discover_companions(ifname=args.interface, timeout=args.timeout)
        if not devs:
            print("No companion or wireless display peers discovered on AWDL.")
            return 0
        for idx, d in enumerate(devs, 1):
            print(f"[{idx}] {d.instance} ({d.service_type}) host={d.host_name} "
                  f"addr=[{d.ipv6}%{args.interface}]:{d.port} model={d.model or '-'}")
        return 0

    if args.display_cmd == "serve":
        srv = DisplayServer(
            ifname=args.interface,
            name=args.name,
            port=args.port,
            source=args.source,
            width=args.width,
            height=args.height,
            fps=args.fps,
            quality=args.quality,
            pipewire_node=args.pipewire_node,
            enable_input=not args.view_only,
        )
        urls = srv.start()
        print("Aurora Wireless Display active (open on iPad Safari, no Apple ID required):")
        for u in urls:
            print(f"  {u}")
        stop = False

        def _sig(_s, _f) -> None:
            nonlocal stop
            stop = True

        signal.signal(signal.SIGINT, _sig)
        signal.signal(signal.SIGTERM, _sig)
        try:
            while not stop:
                time.sleep(0.5)
        finally:
            srv.stop()
        return 0
    return 2


def _without_service(parser: argparse.ArgumentParser):
    """The group for options that a command only has when it does not go through the service."""
    group = parser.add_argument_group("without the service (as root; any of these means --direct)")
    parser.add_argument("--direct", action="store_true",
                        help="Do not go through the service, but use the interface from here (as root)")
    return group


def _defaults(group) -> dict:
    return {a.dest: a.default for a in group._group_actions}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aurora-awdl",
        description="Peer-to-peer file sharing over AWDL and BLE for Aurora Linux",
    )
    parser.add_argument("-i", "--interface", default="awdl0", help="AWDL network interface (default: awdl0)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("on", help="Turn AWDL on")
    sub.add_parser("off", help="Turn AWDL off")
    sub.add_parser("status", help="Show AWDL interface status")
    sub.add_parser("doctor", help="Find out why AWDL does not work, and what to do about it")

    p_recv = sub.add_parser("receive", help="Run AWDL receiver daemon")
    p_recv.add_argument("-d", "--dir", default="~/Downloads/AWDL", help="Directory for received files")
    p_recv.add_argument("-p", "--port", type=int, default=8770, help="HTTPS listen port (default: 8770)")
    p_recv.add_argument("--name", default=None, help="Advertised computer name")
    p_recv.add_argument("--model", default="MacBookAir", help="Advertised model name (default: MacBookAir)")
    p_recv.add_argument("--cert-dir", default=None, help="Directory for TLS certificate/key")
    p_recv.add_argument("--auto-accept", action="store_true", help="Accept incoming transfers without prompting")
    p_recv.add_argument("--quiet-start", type=float, default=20.0, metavar="SECONDS",
                        help="When the AWDL interface is down: bring it up with nothing published "
                             "for SECONDS first (default 20; 0 = publish at once)")
    p_recv.add_argument("--down-on-exit", action="store_true",
                        help="Take the AWDL interface down when the receiver stops (AWDL off)")
    p_recv.add_argument("--hci", type=int, default=0, help="Bluetooth adapter index for BLE wake listener")
    p_recv.add_argument("--no-ble", action="store_true", help="Disable BLE wake listener")
    p_recv.add_argument("--no-service-tlvs", action="store_true",
                        help="Never put our services in the AWDL frames (peers find us by mDNS only)")
    p_recv.add_argument("--flags", type=lambda v: int(v, 0), default=DEFAULT_SHARE_FLAGS,
                        help="AWDL receiver flags advertised in mDNS and the AWDL service TLVs "
                             f"(default: {DEFAULT_SHARE_FLAGS:#x})")
    p_recv.add_argument("--quic", action="store_true", default=True,
                        help="Receive over HTTP/3 (QUIC) and advertise <UUID>._asquic._udp (default when aioquic is installed)")
    p_recv.add_argument("--no-quic", action="store_true",
                        help="Disable HTTP/3 (QUIC) receiver and use HTTPS only")
    p_recv.add_argument("--quic-port", type=int, default=0, help="UDP port for --quic (default: any)")
    p_recv.add_argument("--quic-instance", default=None, help="_asquic._udp instance name (default: a new UUID)")
    p_recv.add_argument("--quic-log-dir", default=None,
                        help="Keep every HTTP/3 request (headers + body) here, for analysis")
    p_recv.add_argument("--quic-tlv", action="store_true", default=True,
                        help="With --quic, put the _asquic PTR in the AWDL service TLVs too")
    p_recv.add_argument("--keep-failed", default=None,
                        help="Directory to keep uploads that could not be unpacked (they are the sender's files)")
    p_recv.add_argument("--instance-id", default=None,
                        help="12-hex AWDL instance ID (default: one per boot, the same for every run)")
    p_recv.add_argument("--host-label", default=None,
                        help='Host name label for the SRV target, AAAA and AWDL arpa TLV (default: the computer '
                             'name; "random": a new UUID for this run)')

    p_disc = sub.add_parser("discover", help="List the devices nearby")
    p_disc.add_argument("-t", "--timeout", type=float, default=None,
                        help="How long to look, in seconds (default: until nobody new answers, at most 20 "
                             "for the first device; without the service 10)")
    alone = _without_service(p_disc)
    alone.add_argument("--hci", type=int, default=0, help="Bluetooth adapter index for BLE wake")
    alone.add_argument("--no-ble", action="store_true", help="Do not transmit BLE proximity wake")
    alone.add_argument("--contacts", action="append", default=[], help="Contact email/phone to hash into BLE wake")

    p_disc.set_defaults(direct_options=_defaults(alone))

    p_send = sub.add_parser("send", help="Send files, folders or a text to a device nearby")
    p_send.add_argument("files", nargs="*", help="Files or folders to send")
    p_send.add_argument("--to", default=None, metavar="NAME", help="The device: its name, or a part of it")
    p_send.add_argument("--text", default=None, help='Send this text or link instead of files ("-": from standard input)')
    p_send.add_argument("-t", "--timeout", type=float, default=None,
                        help="How long to look for the device, in seconds (default: 20; without the service 8)")
    alone = _without_service(p_send)
    alone.add_argument("--peer-id", default=None, help="Target peer mDNS instance ID")
    alone.add_argument("--peer-ip", default=None, help="Direct target IPv6 address (skip mDNS)")
    alone.add_argument("--peer-port", type=int, default=8770, help="Target HTTPS port with --peer-ip")
    alone.add_argument("--name", default=None, help="Sender computer name")
    alone.add_argument("--model", default="MacBookAir", help="Sender model name (default: MacBookAir)")
    alone.add_argument("--host-label", default=None,
                        help='Host name label for the AWDL arpa TLV (default: the computer name; "random": a new UUID)')
    alone.add_argument("--hci", type=int, default=0, help="Bluetooth adapter index for BLE wake")
    alone.add_argument("--no-ble", action="store_true", help="Do not transmit BLE proximity wake")
    alone.add_argument("--contacts", action="append", default=[], help="Contact email/phone to hash into BLE wake")
    alone.add_argument("--to-model", default=None,
                        help="Send to the first peer whose /Discover model or computer name contains this "
                             "(an iPhone sends no model: give a part of its name)")
    alone.add_argument("--transport", choices=("tcp", "quic", "auto"), default="auto",
                        help="Transfer transport: HTTPS, or HTTP/3 where that does not connect (auto, default), "
                             "HTTPS only (tcp), or HTTP/3 only (quic)")
    alone.add_argument("--upload-format", choices=("gzip", "framed"), default="framed",
                        help="Upload body: the iPhone's DVZip frames (default, chunked) or one gzip CPIO stream")
    p_send.set_defaults(direct_options=_defaults(alone))

    p_ap = sub.add_parser("airplay", help="AirPlay discovery, casting, and peer-to-peer receiver")
    ap_sub = p_ap.add_subparsers(dest="airplay_cmd", required=True)
    ap_disc = ap_sub.add_parser("discover", help="Discover AirPlay receivers on AWDL and LAN")
    ap_disc.add_argument("-t", "--timeout", type=float, default=5.0)
    ap_disc.add_argument("--awdl-only", action="store_true", help="Only scan awdl0 (skip LAN)")
    ap_info = ap_sub.add_parser("info", help="Query /server-info on an AirPlay receiver")
    ap_info.add_argument("target", help="Target host[:port] or [ipv6%%iface]:port")
    ap_send = ap_sub.add_parser("send", help="Cast a photo, video file, or URL to an AirPlay receiver")
    ap_send.add_argument("media", help="Path to a local photo/video or an http(s) URL")
    ap_send.add_argument("--target", default=None, help="Target name or IP address (default: first discovered)")
    ap_send.add_argument("-t", "--timeout", type=float, default=5.0)
    ap_send.add_argument("--wait", type=float, default=0.0, help="Keep serving a local video for N seconds (default: until it was played)")
    ap_send.add_argument("--awdl-only", action="store_true")
    ap_recv = ap_sub.add_parser("receive", help="Advertise an AWDL AirPlay photo/URL receiver")
    ap_recv.add_argument("-p", "--port", type=int, default=7000)
    ap_recv.add_argument("-d", "--dir", default="~/Downloads/AirPlay")
    ap_recv.add_argument("--name", default=None)
    ap_recv.add_argument("--hci", type=int, default=0)
    ap_recv.add_argument("--no-ble", action="store_true")

    p_ho = sub.add_parser("handoff", help="BLE Continuity scan, URL handoff, and Universal Clipboard")
    ho_sub = p_ho.add_subparsers(dest="handoff_cmd", required=True)
    ho_scan = ho_sub.add_parser("scan", help="Monitor nearby BLE Continuity (Handoff/Clipboard/AirPlay) beacons")
    ho_scan.add_argument("-t", "--timeout", type=float, default=0.0, help="Stop after N seconds (0 = forever)")
    ho_scan.add_argument("--hci", type=int, default=0)
    ho_push = ho_sub.add_parser("push-url", help="Send a URL (.webloc) to a nearby peer over AWDL")
    ho_push.add_argument("url", help="HTTP(S) URL to hand off")
    ho_push.add_argument("--title", default="Link", help="Bookmark filename title")
    ho_push.add_argument("--to-model", default=None, help="Filter peer by model or computer name")
    ho_push.add_argument("--name", default=None)
    ho_push.add_argument("-t", "--timeout", type=float, default=8.0)
    ho_push.add_argument("--hci", type=int, default=0)
    ho_push.add_argument("--no-ble", action="store_true")
    ho_d = ho_sub.add_parser("daemon", help="Run peer-to-peer Universal Clipboard & Handoff over AWDL")
    ho_d.add_argument("-p", "--port", type=int, default=8774)
    ho_d.add_argument("--name", default=None)
    ho_d.add_argument("--passphrase", default="", 
                      help="The same on both computers (default: $AURORA_AWDL_PASSPHRASE, or it asks)")
    ho_d.add_argument("--no-clipboard", action="store_true", help="Do not watch local clipboard")

    p_clip = sub.add_parser("clipboard", help="Share the clipboard with your iPhone, iPad or Mac")
    clip_sub = p_clip.add_subparsers(dest="clipboard_cmd", required=True)
    clip_sub.add_parser("run", help="Share the clipboard without the AWDL window (which does it too)")
    clip_sub.add_parser("status", help="What is set up")
    clip_imp = clip_sub.add_parser("import", help="Take over your Apple account's files, brought from your Mac")
    clip_imp.add_argument("folder", type=Path)
    clip_sub.add_parser("forget", help="Remove these files from this computer")
    clip_sub.add_parser("pair", help="Pair a Mac that has the helper, to share the clipboard both ways")
    clip_unpair = clip_sub.add_parser("unpair", help="Stop sharing with a paired Mac")
    clip_unpair.add_argument("device", help="Its name, or the number that status shows")

    p_disp = sub.add_parser("display", help="Companion discovery and Wireless Second Display (Sidecar-style)")
    disp_sub = p_disp.add_subparsers(dest="display_cmd", required=True)
    disp_disc = disp_sub.add_parser("discover", help="Discover _companion-link._tcp and wireless displays on AWDL")
    disp_disc.add_argument("-t", "--timeout", type=float, default=5.0)
    disp_srv = disp_sub.add_parser("serve", help="Serve a Wireless Second Display for iPad Safari over AWDL & LAN")
    disp_srv.add_argument("-p", "--port", type=int, default=8775)
    disp_srv.add_argument("--name", default=None)
    disp_srv.add_argument("--source", choices=("auto", "portal", "pipewire", "x11", "test"), default="auto")
    disp_srv.add_argument("--pipewire-node", default=None, help="PipeWire screencast node path")
    disp_srv.add_argument("--width", type=int, default=1600)
    disp_srv.add_argument("--height", type=int, default=1000)
    disp_srv.add_argument("--fps", type=int, default=30)
    disp_srv.add_argument("--quality", type=int, default=80)
    disp_srv.add_argument("--view-only", action="store_true", help="Disable touch/stylus injection")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "receive":
        args.quic_explicit = "--quic" in (argv if argv is not None else sys.argv[1:])
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s.%(msecs)03d %(levelname)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    run = {"on": cmd_switch, "off": cmd_switch, "status": cmd_status, "doctor": cmd_doctor, "receive": cmd_receive, "discover": cmd_discover,
           "send": cmd_send, "airplay": cmd_airplay, "handoff": cmd_handoff, "clipboard": cmd_clipboard, "display": cmd_display}[args.command]
    try:
        return run(args)
    except KeyboardInterrupt:
        return 130
    except Problem as exc:
        print(f"aurora-awdl: {exc}", file=sys.stderr)
        return 1
    except (OSError, RuntimeError, ValueError, http.client.HTTPException) as exc:
        # The other device said no, or went away: that is no crash. -v shows where it happened.
        LOG.error("%s", exc, exc_info=args.verbose)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
