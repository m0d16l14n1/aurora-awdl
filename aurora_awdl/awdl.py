# SPDX-License-Identifier: GPL-2.0-only
"""AWDL network interface lifecycle and IPv6 link-local address helpers."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import logging
import os
from pathlib import Path
import socket
import re
import struct
import subprocess
import threading
import time
from typing import Optional

_LEARNED_MACS: dict[str, str] = {}  # normalized link-local IPv6 -> MAC
_LEARNED_LOCK = threading.Lock()
_LEARNED_MAX = 1024  # anyone on the link can make up addresses

SO_ATTACH_FILTER = getattr(socket, "SO_ATTACH_FILTER", 26)


def _bpf_program() -> bytes:
    """Classic BPF for whole Ethernet frames that are IPv6: pass only what introduces a peer, that
    is ICMPv6 (neighbour discovery), mDNS and the SYN of a TCP connection.

    Without it every packet of a transfer is copied to this process and looked at in Python.
    """
    ld_b, jeq, jset, ldh, ret = 0x30, 0x15, 0x45, 0x28, 0x06
    code = [
        (ld_b, 0, 0, 20),            # 0: next header
        (jeq, 8, 0, 58),             # 1: ICMPv6 -> pass
        (jeq, 7, 0, 0),              # 2: hop-by-hop options (multicast listener reports) -> pass
        (jeq, 0, 2, 6),              # 3: TCP?
        (ld_b, 0, 0, 14 + 40 + 13),  # 4: its flags
        (jset, 4, 3, 0x02),          # 5: SYN -> pass, else drop
        (jeq, 0, 2, 17),             # 6: UDP? else drop
        (ldh, 0, 0, 14 + 40),        # 7: its source port
        (jeq, 1, 0, 5353),           # 8: mDNS -> pass, else drop
        (ret, 0, 0, 0),              # 9: drop
        (ret, 0, 0, 128),            # 10: pass, the first 128 bytes
    ]
    return b"".join(struct.pack("@HBBI", *ins) for ins in code)


def attach_peer_filter(sock: socket.socket) -> bool:
    """Put _bpf_program() on an AF_PACKET socket."""
    prog = _bpf_program()
    buf = ctypes.create_string_buffer(prog, len(prog))
    try:
        sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER,
                        struct.pack("@HP", len(prog) // 8, ctypes.addressof(buf)))
        return True
    except OSError as exc:
        LOG.debug("packet filter: %s", exc)
        return False


def remember_peer_mac(ipv6: str, mac: str) -> None:
    """Record a learned (link-local IPv6 -> MAC) mapping (covers non-EUI-64 / RFC 7217 peers)."""
    addr = ipv6.split("%", 1)[0].strip().lower()
    if addr.startswith("fe80:") and len(mac.split(":")) == 6:
        with _LEARNED_LOCK:
            if addr not in _LEARNED_MACS and len(_LEARNED_MACS) >= _LEARNED_MAX:
                _LEARNED_MACS.clear()
            _LEARNED_MACS[addr] = mac.lower()


def lookup_learned_mac(ipv6: str) -> Optional[str]:
    addr = ipv6.split("%", 1)[0].strip().lower()
    with _LEARNED_LOCK:
        return _LEARNED_MACS.get(addr)


class NeighborLearner:
    """Passively learns exact (IPv6 -> MAC) pairs on awdl0 so non-EUI-64 peers get permanent neighbors."""

    def __init__(self, ifname: str, local_mac: str = "") -> None:
        self.ifname = ifname
        self.local_mac = local_mac.lower()
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._seen: dict[str, str] = {}

    def start(self) -> bool:
        try:
            # Protocol 0: nothing arrives until bind(), so no packet slips past the filter
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        except OSError as exc:
            LOG.debug("NeighborLearner on %s unavailable: %s", self.ifname, exc)
            return False
        try:
            attach_peer_filter(sock)
            sock.bind((self.ifname, 0x86DD))
            sock.settimeout(0.5)
        except OSError as exc:
            LOG.debug("NeighborLearner on %s unavailable: %s", self.ifname, exc)
            sock.close()
            return False
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name=f"awdl-neigh-{self.ifname}", daemon=True)
        self._thread.start()
        return True

    def _loop(self) -> None:
        sock = self._sock
        assert sock is not None
        while not self._stop.is_set():
            try:
                pkt = sock.recv(128)
            except socket.timeout:
                continue
            except OSError as exc:
                # ENETDOWN when the interface goes down; the socket works again once it is back up
                if not self._stop.wait(1.0):
                    LOG.debug("NeighborLearner on %s: %s", self.ifname, exc)
                continue
            try:
                self._note(pkt)
            except Exception as exc:
                LOG.debug("NeighborLearner on %s: %s", self.ifname, exc)

    def _note(self, pkt: bytes) -> None:
        if len(pkt) < 54:
            return
        src_mac = ":".join(f"{b:02x}" for b in pkt[6:12])
        if src_mac == self.local_mac or src_mac == "00:00:00:00:00:00" or pkt[6] & 0x01:
            return
        raw_ip = pkt[22:38]
        if raw_ip[0] != 0xFE or (raw_ip[1] & 0xC0) != 0x80:
            return
        src_ip = socket.inet_ntop(socket.AF_INET6, raw_ip).lower()
        if self._seen.get(src_ip) == src_mac:
            return
        if len(self._seen) >= _LEARNED_MAX:
            self._seen.clear()
        self._seen[src_ip] = src_mac
        remember_peer_mac(src_ip, src_mac)
        # Only install permanent neighbor proactively when EUI-64 inversion would miss it.
        if ipv6_eui64_to_mac(src_ip) != src_mac:
            LOG.info("Learned non-EUI-64 AWDL peer neighbor %s -> %s", src_ip, src_mac)
            ensure_peer_neighbor(self.ifname, src_ip, mac=src_mac, register=False)

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

from .names import dns_label

from .mdns import (
    SHARE_SERVICE,
    DEFAULT_SHARE_FLAGS,
    TYPE_PTR,
    TYPE_SRV,
    TYPE_TXT,
    SharePeer,
    parse_txt_record,
)

LOG = logging.getLogger(__name__)

AWDL_TLV_SERVICE_RESPONSE = 0x02
AWDL_SVC_TLVS_MAX = 220
_AWDL_DNS_SUFFIXES: dict[int, str] = {
    0xC00C: "local.",
    0xC015: "_tcp.local.",
    0xC017: "_udp.local.",
}


@dataclass(frozen=True)
class InterfaceInfo:
    """Resolved state for the peer-to-peer Wi-Fi interface."""

    name: str
    ifindex: int
    mac: str
    ipv6_link_local: str
    is_up: bool


def mac_to_eui64_link_local(mac: str) -> str:
    """Derive RFC 4291 modified EUI-64 IPv6 link-local address from a MAC address."""
    parts = [int(octet, 16) for octet in mac.strip().split(":")]
    if len(parts) != 6 or any(not (0 <= p <= 255) for p in parts):
        raise ValueError(f"invalid MAC address: {mac!r}")
    eui = [
        parts[0] ^ 0x02,
        parts[1],
        parts[2],
        0xFF,
        0xFE,
        parts[3],
        parts[4],
        parts[5],
    ]
    words = [
        (eui[0] << 8) | eui[1],
        (eui[2] << 8) | eui[3],
        (eui[4] << 8) | eui[5],
        (eui[6] << 8) | eui[7],
    ]
    raw = b"\xfe\x80\x00\x00\x00\x00\x00\x00" + b"".join(
        w.to_bytes(2, "big") for w in words
    )
    return socket.inet_ntop(socket.AF_INET6, raw)


def ipv6_eui64_to_mac(ipv6: str) -> Optional[str]:
    """Invert an RFC 4291 modified EUI-64 IPv6 link-local address back to a MAC."""
    addr = ipv6.split("%", 1)[0].strip()
    try:
        raw = socket.inet_pton(socket.AF_INET6, addr)
    except OSError:
        return None
    if raw[:8] != b"\xfe\x80\x00\x00\x00\x00\x00\x00":
        return None
    if raw[11] != 0xFF or raw[12] != 0xFE:
        return None
    mac_bytes = bytes([
        raw[8] ^ 0x02,
        raw[9],
        raw[10],
        raw[13],
        raw[14],
        raw[15],
    ])
    return ":".join(f"{b:02x}" for b in mac_bytes)


def read_interface_mac(ifname: str, sysfs_root: Path = Path("/sys/class/net")) -> Optional[str]:
    """Read the hardware MAC address of an interface from sysfs."""
    addr_path = sysfs_root / ifname / "address"
    try:
        mac = addr_path.read_text(encoding="utf-8").strip().lower()
    except OSError:
        return None
    if len(mac.split(":")) != 6:
        return None
    return mac


def read_interface_operstate(ifname: str, sysfs_root: Path = Path("/sys/class/net")) -> str:
    """Read the operational state of an interface from sysfs."""
    state_path = sysfs_root / ifname / "operstate"
    try:
        return state_path.read_text(encoding="utf-8").strip().lower()
    except OSError:
        return "unknown"


def get_interface_info(ifname: str = "awdl0") -> Optional[InterfaceInfo]:
    """Inspect a Linux network interface and return its IPv6 link-local details."""
    try:
        ifindex = socket.if_nametoindex(ifname)
    except OSError:
        return None
    mac = read_interface_mac(ifname)
    if not mac:
        return None
    oper = read_interface_operstate(ifname)
    return InterfaceInfo(
        name=ifname,
        ifindex=ifindex,
        mac=mac,
        ipv6_link_local=mac_to_eui64_link_local(mac),
        is_up=oper in ("up", "unknown"),
    )


class Problem(Exception):
    """Something the user has to know: its text is the whole message."""


def why_no_interface(ifname: str = "awdl0", root: Path = Path("/")) -> tuple[str, str]:
    """Why there is no AWDL interface, and what to do about it."""
    driver = root / "sys/module/apple_centauri"
    if not driver.is_dir():
        return "The Wi-Fi driver with AWDL (apple_centauri) is not loaded: it is for Macs with Apple's N1 chip", ""
    try:
        on = (driver / "parameters/awdl_enable").read_text().strip() in ("Y", "1")
    except OSError:
        return "The Wi-Fi driver of this kernel has no AWDL", "Install a newer kernel (aurora-silicon/linux#3462)"
    if on:
        return f"The Wi-Fi driver did not make {ifname}", "sudo dmesg | grep -i awdl"
    why = "AWDL is turned off in the Wi-Fi driver"
    if (root / "etc/modprobe.d/aurora-awdl.conf").exists():
        return why, ("Restart: /etc/modprobe.d/aurora-awdl.conf turns it on. If it was there at the last start "
                     "already, add apple_centauri.awdl_enable=1 to the kernel's command line")
    return why, ("Turn it on, then restart:\n"
                 "echo 'options apple_centauri awdl_enable=1' | sudo tee /etc/modprobe.d/aurora-awdl.conf")


def no_service(ifname: str = "awdl0") -> str:
    """For the window and the panel, when the service does not answer."""
    why = "The AWDL service (aurora-awdld) is not running" if link_state(ifname)[0] else why_no_interface(ifname)[0]
    return f"{why}. “aurora-awdl doctor” in a terminal says what to do."


def _pause(seconds: float, stop: Optional[threading.Event]) -> bool:
    """Sleep; True if stop was set meanwhile."""
    if stop is None:
        time.sleep(seconds)
        return False
    return stop.wait(seconds)


def _bring_link_up_retry(ifname: str, retries: int = 15, delay: float = 1.0,
                         stop: Optional[threading.Event] = None) -> bool:
    """Run `ip link set dev <ifname> up`, retrying cleanly if a Wi-Fi scan holds the radio (-EBUSY)."""
    for attempt in range(max(1, retries)):
        try:
            res = subprocess.run(
                ["ip", "link", "set", "dev", ifname, "up"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            LOG.warning("Failed to bring %s up via ip(8): %s", ifname, exc)
            return False
        if res is None or res.returncode == 0:
            return True
        err = res.stderr.strip()
        if "busy" in err.lower() and attempt + 1 < retries:
            LOG.info("%s busy (Wi-Fi scan in progress); retrying in %.1f s (%d/%d)",
                     ifname, delay, attempt + 1, retries)
            if _pause(delay, stop):
                return False
            continue
        LOG.warning("ip link set %s up failed: %s", ifname, err)
        return False
    return False


def ensure_interface_up(ifname: str = "awdl0",
                        stop: Optional[threading.Event] = None) -> Optional[InterfaceInfo]:
    """Bring the AWDL interface up and ensure its EUI-64 IPv6 link-local address exists."""
    info = get_interface_info(ifname)
    if info is None:
        LOG.warning("Interface %s not present", ifname)
        return None
    if not _bring_link_up_retry(ifname, stop=stop):
        return None
    try:
        subprocess.run(
            [
                "ip",
                "-6",
                "addr",
                "replace",
                f"{info.ipv6_link_local}/64",
                "dev",
                ifname,
                "scope",
                "link",
                "nodad",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        LOG.warning("Failed to configure %s via ip(8): %s", ifname, exc)
    _wait_address_usable(ifname, info.ipv6_link_local)
    return get_interface_info(ifname) or info


def _wait_address_usable(ifname: str, addr: str, timeout: float = 4.0) -> None:
    """Wait while the kernel still holds the link-local address as tentative.

    Bringing the link up makes the kernel add the same EUI-64 address itself, with duplicate
    address detection; "addr replace ... nodad" does not clear that flag, and bind() fails with
    EADDRNOTAVAIL until detection ends (about a second).
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            out = subprocess.run(["ip", "-6", "-o", "addr", "show", "dev", ifname],
                                 capture_output=True, text=True, timeout=5, check=False).stdout
        except (OSError, subprocess.SubprocessError):
            return
        line = next((l for l in out.splitlines() if f" {addr}/" in l), "")
        if line and "tentative" not in line:
            return
        time.sleep(0.2)
    LOG.warning("%s on %s is still not usable after %.0f s", addr, ifname, timeout)


def interface_admin_up(ifname: str = "awdl0") -> bool:
    """True when the interface is administratively up (IFF_UP)."""
    try:
        return bool(int(Path(f"/sys/class/net/{ifname}/flags").read_text().strip(), 16) & 0x1)
    except (OSError, ValueError):
        return False


def link_state(ifname: str = "awdl0") -> tuple[int, bool, bool]:
    """(interface index, administratively up, has a carrier); index 0: there is no such interface."""
    try:
        index = socket.if_nametoindex(ifname)
    except OSError:
        return 0, False, False
    up = interface_admin_up(ifname)
    try:
        carrier = Path(f"/sys/class/net/{ifname}/carrier").read_text().strip() == "1"
    except OSError:  # as it answers for an interface that is down
        carrier = False
    return index, up, carrier


def _set_ipv6_disabled(ifname: str, disabled: bool) -> None:
    try:
        Path(f"/proc/sys/net/ipv6/conf/{ifname}/disable_ipv6").write_text("1" if disabled else "0")
    except OSError as exc:
        LOG.debug("disable_ipv6 on %s: %s", ifname, exc)


def quiet_start(ifname: str = "awdl0", seconds: float = 20.0,
                debugfs_root: Path = Path("/sys/kernel/debug/apple_centauri"),
                stop: Optional[threading.Event] = None) -> bool:
    """Start a new AWDL session with nothing in it for a while, as the sessions peers answered began.

    Only when the interface is down (a session we start ourselves): no service TLVs, the
    driver's default host name, IPv6 off so nothing is sent; after @seconds IPv6 goes back on
    in the same session. Returns True when it ran. Setting stop ends the wait early.
    """
    if seconds <= 0 or interface_admin_up(ifname):
        return False
    clear_awdl_service_tlvs(debugfs_root=debugfs_root)
    set_awdl_arpa("aurora", debugfs_root=debugfs_root)
    _set_ipv6_disabled(ifname, True)
    if not _bring_link_up_retry(ifname, stop=stop):
        _set_ipv6_disabled(ifname, False)
        return False
    LOG.info("Quiet AWDL start: nothing published for %.0f s", seconds)
    _pause(seconds, stop)
    _set_ipv6_disabled(ifname, False)
    return True


def bring_interface_down(ifname: str = "awdl0") -> bool:
    """Take the AWDL interface down, which stops AWDL in the driver and the firmware."""
    try:
        res = subprocess.run(
            ["ip", "link", "set", "dev", ifname, "down"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        LOG.warning("Failed to take %s down via ip(8): %s", ifname, exc)
        return False
    if res.returncode != 0:
        LOG.warning("ip link set %s down: %s", ifname, res.stderr.strip())
        return False
    return True


def _find_debugfs_file(name: str, debugfs_root: Path) -> Optional[Path]:
    """Locate a driver debugfs file (direct or per-PCI-device subdir)."""
    direct = debugfs_root / name
    if direct.exists():
        return direct
    if debugfs_root.is_dir():
        for child in sorted(debugfs_root.iterdir()):
            cand = child / name
            if cand.exists():
                return cand
    return None


def _find_peer_ctl(debugfs_root: Path) -> Optional[Path]:
    """Locate the driver's awdl_peers debugfs file (direct or per-PCI-device subdir)."""
    return _find_debugfs_file("awdl_peers", debugfs_root)


def add_awdl_peer(mac: str, debugfs_root: Path = Path("/sys/kernel/debug/apple_centauri")) -> bool:
    """Register a discovered AWDL peer MAC with the kernel driver if supported."""
    peer_ctl = _find_peer_ctl(debugfs_root)
    if peer_ctl is None:
        return False
    try:
        peer_ctl.write_text(f"add {mac}\n", encoding="utf-8")
        return True
    except OSError as exc:
        LOG.debug("awdl_peers add failed for %s: %s", mac, exc)
        return False


def remove_awdl_peer(mac: str, debugfs_root: Path = Path("/sys/kernel/debug/apple_centauri")) -> bool:
    """Remove an AWDL peer MAC from the kernel driver if supported."""
    peer_ctl = _find_peer_ctl(debugfs_root)
    if peer_ctl is None:
        return False
    try:
        peer_ctl.write_text(f"del {mac}\n", encoding="utf-8")
        return True
    except OSError as exc:
        LOG.debug("awdl_peers del failed for %s: %s", mac, exc)
        return False


def set_awdl_arpa(hostname: str, debugfs_root: Path = Path("/sys/kernel/debug/apple_centauri")) -> bool:
    """Publish the local ARPA hostname label into AWDL beacon TLVs if supported."""
    arpa_ctl = _find_debugfs_file("awdl_arpa", debugfs_root)
    if arpa_ctl is None:
        return False
    label = hostname.strip().removesuffix(".local.").removesuffix(".local")
    label = dns_label(label, fallback="")
    if not label:
        return False
    try:
        arpa_ctl.write_text(f"{label}\n", encoding="utf-8")
        return True
    except OSError as exc:
        LOG.debug("awdl_arpa write failed for %s: %s", label, exc)
        return False


def read_awdl_status(debugfs_root: Path = Path("/sys/kernel/debug/apple_centauri")) -> Optional[str]:
    """Read driver debugfs awdl_status if readable."""
    status_file = _find_debugfs_file("awdl_status", debugfs_root)
    if status_file is None:
        return None
    try:
        return status_file.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def awdl_status_counter(text: Optional[str], name: str) -> Optional[int]:
    """One "name=value" counter from awdl_status text (None when it is not there)."""
    if not text:
        return None
    for word in text.split():
        key, sep, value = word.partition("=")
        if sep and key == name:
            try:
                return int(value, 0)
            except ValueError:
                return None
    return None


def _boot_minus_monotonic() -> float:
    """Seconds the system spent suspended so far (CLOCK_BOOTTIME counts them, CLOCK_MONOTONIC not)."""
    return time.clock_gettime(time.CLOCK_BOOTTIME) - time.monotonic()


class SessionWatch:
    """Republishes our services when a new AWDL session starts under a running receiver.

    Peers answered the sessions that began with nothing published and then added our services,
    not the ones that began with them already in place (J815 runs 20261128-101959, -104531). After
    a suspend the driver starts a new session with the old services in it (run 20261128-143609:
    awdl_status starts 2 -> 3, svc_tlvs 135), and no peer asked us for anything in the next 90 s;
    with the services off for 20 s and then back, the iPhone's /Discover came within 0.1 s.

    poll() is called from the receive loop: on a new session (the driver's "starts" counter, or a
    suspend seen in the clocks) it calls clear(), and @quiet seconds later republish().
    """

    def __init__(self, clear, republish, quiet: float = 20.0,
                 read_status=read_awdl_status, slept=_boot_minus_monotonic,
                 now=time.monotonic) -> None:
        self._clear, self._republish, self.quiet = clear, republish, quiet
        self._read, self._slept, self._now = read_status, slept, now
        self._starts = awdl_status_counter(self._read(), "starts")
        self._slept0 = self._slept()
        self._until: Optional[float] = None

    def poll(self) -> None:
        why = None
        starts = awdl_status_counter(self._read(), "starts")
        if starts is not None and self._starts is not None and starts > self._starts:
            why = f"AWDL session restarted (starts {self._starts} -> {starts})"
        if starts is not None:
            self._starts = starts
        slept = self._slept()
        if slept - self._slept0 > 2.0:
            why = why or f"resumed after {slept - self._slept0:.0f} s of suspend"
        self._slept0 = slept
        if why is not None and self.quiet > 0:
            if self._until is None:
                LOG.info("%s: nothing published for %.0f s, then the services again", why, self.quiet)
                self._clear()
            self._until = self._now() + self.quiet
        if self._until is not None and self._now() >= self._until:
            self._until = None
            LOG.info("Publishing the services again in this AWDL session")
            self._republish()


def _encode_awdl_dns_name(name: str) -> bytes:
    """Encode a DNS-SD name using compact AWDL suffix pointers when possible."""
    lower = name.rstrip(".") + "."
    suffix = b"\x00"
    prefix = lower
    if lower.endswith("._tcp.local."):
        prefix = lower[: -len("._tcp.local.")]
        suffix = b"\xc0\x15"
    elif lower.endswith("._udp.local."):
        prefix = lower[: -len("._udp.local.")]
        suffix = b"\xc0\x17"
    elif lower.endswith(".local."):
        prefix = lower[: -len(".local.")]
        suffix = b"\xc0\x0c"
    else:
        prefix = lower.rstrip(".")

    out = bytearray()
    if prefix:
        for label in prefix.split("."):
            raw = label.encode("utf-8")
            if not (1 <= len(raw) <= 63):
                raise ValueError(f"invalid AWDL DNS label: {label!r}")
            out.append(len(raw))
            out.extend(raw)
    out.extend(suffix)
    return bytes(out)


def decode_awdl_dns_name(raw: bytes) -> str:
    """Decode an AWDL DNS-SD name with standard suffix compression pointers."""
    labels: list[str] = []
    pos = 0
    while pos < len(raw):
        length = raw[pos]
        if length == 0:
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(raw):
                break
            marker = (length << 8) | raw[pos + 1]
            suffix = _AWDL_DNS_SUFFIXES.get(marker)
            if suffix:
                return (".".join(labels) + "." + suffix) if labels else suffix
            break
        pos += 1
        if pos + length > len(raw):
            break
        labels.append(raw[pos : pos + length].decode("utf-8", errors="replace"))
        pos += length
    return ".".join(labels) + "." if labels else ""


def _pack_service_response_tlv(name: str, dns_type: int, rdata: bytes) -> bytes:
    enc_name = _encode_awdl_dns_name(name)
    body = struct.pack("<H", len(enc_name)) + enc_name + struct.pack("<BBH", dns_type, 0, len(rdata)) + rdata
    return struct.pack("<BH", AWDL_TLV_SERVICE_RESPONSE, len(body)) + body


def build_share_service_tlvs(
    instance_id: str,
    host_label: str,
    port: int,
    flags: int = DEFAULT_SHARE_FLAGS,
    quic_instance: Optional[str] = None,
) -> bytes:
    """Build AWDL Service Response (0x02) TLVs for _airdrop._tcp.local.

    With quic_instance also the PTR of "<quic_instance>._asquic._udp.local." (a Mac adds only
    the PTR for it: "service PTR advertise tlvLen 61" in its trace)."""
    clean_host = "".join(c if c.isalnum() or c == "-" else "-" for c in host_label.strip()).strip("-")[:63]
    if not clean_host:
        clean_host = "aurora"
    full_instance = f"{instance_id}.{SHARE_SERVICE}"
    host_fqdn = f"{clean_host}.local."

    ptr_rdata = _encode_awdl_dns_name(full_instance)
    srv_rdata = struct.pack("!HHH", 0, 0, port) + _encode_awdl_dns_name(host_fqdn)
    txt_entry = f"flags={flags}".encode("ascii")
    txt_rdata = bytes([len(txt_entry)]) + txt_entry

    tlvs = b"".join(
        [
            _pack_service_response_tlv(SHARE_SERVICE, TYPE_PTR, ptr_rdata),
            _pack_service_response_tlv(full_instance, TYPE_SRV, srv_rdata),
            _pack_service_response_tlv(full_instance, TYPE_TXT, txt_rdata),
        ]
    )
    if quic_instance:
        q_full = f"{quic_instance}._asquic._udp.local."
        tlvs += _pack_service_response_tlv("_asquic._udp.local.", TYPE_PTR, _encode_awdl_dns_name(q_full))
    if len(tlvs) > AWDL_SVC_TLVS_MAX:
        raise ValueError(f"AWDL service TLVs exceed {AWDL_SVC_TLVS_MAX} bytes ({len(tlvs)})")
    return tlvs


def set_awdl_service_tlvs(
    tlvs: bytes,
    debugfs_root: Path = Path("/sys/kernel/debug/apple_centauri"),
) -> bool:
    """Publish raw AWDL over-the-air service TLVs into driver MIF templates."""
    svc_ctl = _find_debugfs_file("awdl_service_tlvs", debugfs_root)
    if svc_ctl is None:
        return False
    try:
        svc_ctl.write_bytes(tlvs)
        return True
    except OSError as exc:
        LOG.debug("awdl_service_tlvs write failed (%d bytes): %s", len(tlvs), exc)
        return False


def clear_awdl_service_tlvs(
    debugfs_root: Path = Path("/sys/kernel/debug/apple_centauri"),
) -> bool:
    """Clear published AWDL over-the-air service TLVs.

    The driver clears them on a zero-length write. A buffered file object
    never issues one (Path.write_bytes(b"") only opens the file), so write
    through the raw descriptor.
    """
    svc_ctl = _find_debugfs_file("awdl_service_tlvs", debugfs_root)
    if svc_ctl is None:
        return False
    try:
        fd = os.open(svc_ctl, os.O_WRONLY)
        try:
            os.write(fd, b"")
        finally:
            os.close(fd)
        return True
    except OSError as exc:
        LOG.debug("awdl_service_tlvs clear failed: %s", exc)
        return False


def parse_awdl_services(text: str, ifname: str = "awdl0") -> list[SharePeer]:
    """Assemble SharePeer entries from driver debugfs awdl_services output."""
    per_mac: dict[str, dict[str, object]] = {}
    for line in text.splitlines():
        fields: dict[str, str] = {}
        for token in line.strip().split():
            if "=" in token:
                k, v = token.split("=", 1)
                fields[k] = v
        mac = fields.get("mac", "").lower()
        if len(mac.split(":")) != 6:
            continue
        try:
            dns_type = int(fields.get("type", "0"), 0)
            name_raw = bytes.fromhex(fields.get("name", ""))
            rdata_raw = bytes.fromhex(fields.get("rdata", ""))
        except ValueError:
            continue
        name = decode_awdl_dns_name(name_raw).lower()
        if not name:
            continue
        slot = per_mac.setdefault(
            mac,
            {
                "arpa": "",
                "ptrs": set(),
                "srvs": {},
                "txts": {},
            },
        )
        arpa = fields.get("arpa", "")
        if arpa and arpa != "-":
            slot["arpa"] = arpa
        if dns_type == TYPE_PTR and name == SHARE_SERVICE:
            target = decode_awdl_dns_name(rdata_raw).lower()
            if target:
                slot["ptrs"].add(target)  # type: ignore[union-attr]
        elif dns_type == TYPE_SRV and len(rdata_raw) >= 6:
            _prio, _weight, port = struct.unpack_from("!HHH", rdata_raw, 0)
            target_host = decode_awdl_dns_name(rdata_raw[6:]).lower()
            if port > 0:
                slot["srvs"][name] = (target_host, port)  # type: ignore[index]
        elif dns_type == TYPE_TXT:
            slot["txts"][name] = parse_txt_record(rdata_raw)  # type: ignore[index]

    peers: list[SharePeer] = []
    for mac, slot in per_mac.items():
        try:
            ipv6 = mac_to_eui64_link_local(mac)
        except ValueError:
            continue
        arpa = str(slot["arpa"])
        ptrs: set[str] = slot["ptrs"]  # type: ignore[assignment]
        srvs: dict[str, tuple[str, int]] = slot["srvs"]  # type: ignore[assignment]
        txts: dict[str, dict[str, str]] = slot["txts"]  # type: ignore[assignment]
        instances = set(ptrs)
        for svc_name in srvs:
            if svc_name.endswith("." + SHARE_SERVICE):
                instances.add(svc_name)
        for svc_name in sorted(instances):
            srv = srvs.get(svc_name)
            if not srv:
                continue
            host_name, port = srv
            if not host_name:
                host_name = f"{arpa}.local." if arpa else f"{mac.replace(':', '')}.local."
            txt_map = txts.get(svc_name, {})
            try:
                flags_val = int(txt_map.get("flags", "0"), 0)
            except ValueError:
                flags_val = 0
            instance_id = svc_name.removesuffix("." + SHARE_SERVICE)
            peers.append(
                SharePeer(
                    instance_id=instance_id,
                    service_name=svc_name,
                    host_name=host_name,
                    ipv6=ipv6,
                    port=port,
                    flags=flags_val,
                    ifname=ifname,
                )
            )
    return peers


def read_awdl_service_peers(
    ifname: str = "awdl0",
    debugfs_root: Path = Path("/sys/kernel/debug/apple_centauri"),
) -> list[SharePeer]:
    """Read AWDL peers discovered via AWDL MIF Service Response TLVs."""
    svc_file = _find_debugfs_file("awdl_services", debugfs_root)
    if svc_file is None:
        return []
    try:
        text = svc_file.read_text(encoding="utf-8")
    except OSError:
        return []
    return parse_awdl_services(text, ifname=ifname)


_LINK_PEER_RE = re.compile(r"^(?:seq )?((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\b(?:.*\bage_ms=(\d+))?", re.M)


def parse_awdl_link_peers(text: str, max_age_ms: int = 30000) -> list[str]:
    """The AWDL peers in the driver's awdl_peers listing (data peers and peer sequences), recent ones only."""
    seen: list[str] = []
    for m in _LINK_PEER_RE.finditer(text):
        mac, age = m.group(1), m.group(2)
        if age is not None and int(age) > max_age_ms:
            continue
        if mac not in seen and mac != "ff:ff:ff:ff:ff:ff":
            seen.append(mac)
    return seen


def read_awdl_link_peers(
    debugfs_root: Path = Path("/sys/kernel/debug/apple_centauri"),
    max_age_ms: int = 30000,
) -> list[str]:
    """The AWDL peers the driver hears now (MACs), from its awdl_peers file."""
    peers_file = _find_debugfs_file("awdl_peers", debugfs_root)
    if peers_file is None:
        return []
    try:
        return parse_awdl_link_peers(peers_file.read_text(encoding="utf-8"), max_age_ms)
    except OSError:
        return []


def ensure_peer_neighbor(
    ifname: str,
    ipv6: str,
    mac: Optional[str] = None,
    debugfs_root: Path = Path("/sys/kernel/debug/apple_centauri"),
    register: bool = True,
) -> Optional[str]:
    """Pre-seed an AWDL peer's IPv6 neighbor entry (and with register, add the peer to the driver).

    A Mac does not answer our neighbor solicitations: without the entry its SYNs to us
    get no SYN-ACK (178 SYNs, 80 unanswered solicitations in one J815 run). The entry is
    permanent, so it does not age back into solicitations; it maps the EUI-64 address
    Apple peers use on AWDL to its MAC.
    """
    resolved_mac = mac.lower() if mac else (lookup_learned_mac(ipv6) or ipv6_eui64_to_mac(ipv6))
    if not resolved_mac:
        return None
    remember_peer_mac(ipv6, resolved_mac)
    if register:
        add_awdl_peer(resolved_mac, debugfs_root=debugfs_root)
    addr = ipv6.split("%", 1)[0].strip()
    try:
        subprocess.run(
            [
                "ip",
                "-6",
                "neigh",
                "replace",
                addr,
                "lladdr",
                resolved_mac,
                "dev",
                ifname,
                "nud",
                "permanent",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        LOG.debug("ip -6 neigh replace failed for %s (%s): %s", addr, resolved_mac, exc)
    return resolved_mac
