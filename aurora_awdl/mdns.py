# SPDX-License-Identifier: GPL-2.0-only
"""Zero-dependency IPv6 link-local mDNS/DNS-SD for _airdrop._tcp.local.

Implements RFC 6762 / RFC 6763 wire encoding and decoding scoped strictly to
an interface (such as awdl0) over multicast ff02::fb port 5353.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import partial
import logging
import re
import socket
import struct
import threading
import time
from typing import Callable, Optional

LOG = logging.getLogger(__name__)

MDNS_IPV6_GROUP = "ff02::fb"
MDNS_PORT = 5353
SHARE_SERVICE = "_airdrop._tcp.local."
ASQUIC_SERVICE = "_asquic._udp.local."
AIRPLAY_SERVICE = "_airplay._tcp.local."
RAOP_SERVICE = "_raop._tcp.local."
COMPANION_SERVICE = "_companion-link._tcp.local."
HANDOFF_SERVICE = "_aurora-handoff._tcp.local."
DISPLAY_SERVICE = "_aurora-display._tcp.local."

# DNS record types & classes
TYPE_A = 1
TYPE_PTR = 12
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_SRV = 33
TYPE_NSEC = 47
TYPE_ANY = 255
CLASS_IN = 1
CLASS_IN_FLUSH = 0x8001

# Standard receiver capability flags advertised in the AWDL TXT record.
DEFAULT_SHARE_FLAGS = 0x03FB

# Records kept per kind: anyone on the link can announce as many as they like
MAX_RECORDS = 512
# Two multicast answers are at least this far apart. A room full of devices asks every second each,
# and multicast is the slowest thing the radio sends: it takes the air from a running transfer.
ANSWER_INTERVAL = 0.25


@dataclass
class SharePeer:
    """A peer discovered via _airdrop._tcp.local. over AWDL."""

    instance_id: str
    service_name: str
    host_name: str
    ipv6: str
    port: int
    flags: int = 0
    ifname: str = "awdl0"
    last_seen: float = field(default_factory=time.monotonic)


@dataclass
class ServiceRecord:
    """A generic DNS-SD service discovered over link-local mDNS."""

    service_type: str
    instance: str
    full_name: str
    host_name: str
    port: int
    ipv6: str = ""
    ipv4: str = ""
    txt: dict[str, str] = field(default_factory=dict)
    ifname: str = "awdl0"
    last_seen: float = field(default_factory=time.monotonic)


def encode_txt_record(entries: dict[str, str]) -> bytes:
    """Encode RFC 6763 key=value TXT strings (single 0x00 byte if empty)."""
    if not entries:
        return b"\x00"
    out = bytearray()
    for k, v in entries.items():
        raw = f"{k}={v}".encode("utf-8") if v != "" else k.encode("utf-8")
        if len(raw) > 255:
            raw = raw[:255]
        out.append(len(raw))
        out.extend(raw)
    return bytes(out)


# Between here and the wire a name is text with dots between its labels. A dot inside a label (the
# name of a computer, "Air 15.3") is written "\." and a backslash "\\", as DNS tools do.
_LABEL_RE = re.compile(r"((?:[^.\\]|\\.)*)(\.|$)", re.S)


def escape_label(label: str) -> str:
    """One label, as it is written inside a dotted name."""
    return label.replace("\\", "\\\\").replace(".", "\\.")


def unescape_label(text: str) -> str:
    return re.sub(r"\\(.)", r"\1", text, flags=re.S)


def instance_label(name: str) -> str:
    """A name people gave their computer, as the instance name of a service: one label, so at most
    63 bytes, and not empty."""
    raw = " ".join(name.split()).encode("utf-8", "replace")[:63]
    return raw.decode("utf-8", "ignore").strip() or "Linux"


def build_generic_service_announcement(
    service_type: str,
    instance_name: str,
    host_label: str,
    ipv6: str,
    port: int,
    txt: Optional[dict[str, str]] = None,
    ttl: int = 120,
    ipv4: Optional[str] = None,
) -> bytes:
    """Build an mDNS response advertising any DNS-SD service (PTR+SRV+TXT+AAAA[+A]+NSEC)."""
    svc = service_type if service_type.endswith(".") else service_type + "."
    full_instance = f"{escape_label(instance_label(instance_name))}.{svc}"
    host_fqdn = f"{host_label}.local."
    txt_rdata = encode_txt_record(txt or {})
    srv_rdata = struct.pack("!HHH", 0, 0, port) + encode_dns_name(host_fqdn)
    aaaa_rdata = socket.inet_pton(socket.AF_INET6, ipv6)
    answers_list = [
        _pack_rr(svc, TYPE_PTR, CLASS_IN, ttl, encode_dns_name(full_instance)),
        _pack_rr(full_instance, TYPE_SRV, CLASS_IN_FLUSH, ttl, srv_rdata),
        _pack_rr(full_instance, TYPE_TXT, CLASS_IN_FLUSH, ttl, txt_rdata),
        _pack_rr(host_fqdn, TYPE_AAAA, CLASS_IN_FLUSH, ttl, aaaa_rdata),
    ]
    host_types: tuple[int, ...] = (TYPE_AAAA,)
    if ipv4:
        answers_list.append(_pack_rr(host_fqdn, TYPE_A, CLASS_IN_FLUSH, ttl, socket.inet_aton(ipv4)))
        host_types = (TYPE_A, TYPE_AAAA)
    additional_list = [
        _pack_rr(host_fqdn, TYPE_NSEC, CLASS_IN_FLUSH, ttl, _nsec_rdata(host_fqdn, host_types)),
        _pack_rr(full_instance, TYPE_NSEC, CLASS_IN_FLUSH, ttl,
                 _nsec_rdata(full_instance, (TYPE_TXT, TYPE_SRV))),
    ]
    header = struct.pack("!HHHHHH", 0, 0x8400, 0, len(answers_list), 0, len(additional_list))
    return header + b"".join(answers_list) + b"".join(additional_list)


def encode_dns_name(name: str) -> bytes:
    """Encode a dotted DNS domain name into length-prefixed labels."""
    out = bytearray()
    pos, labels = 0, []
    while pos < len(name) or not labels:
        m = _LABEL_RE.match(name, pos)
        if m is None or m.end() == pos:
            raise ValueError(f"invalid DNS name: {name!r}")
        labels.append(unescape_label(m[1]))
        pos = m.end()
    for label in labels:
        raw = label.encode("utf-8")
        if not (1 <= len(raw) <= 63):
            raise ValueError(f"invalid DNS label length: {label!r}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS name with RFC 1035 compression pointer support."""
    labels: list[str] = []
    jumped = False
    end_offset = offset
    seen_offsets: set[int] = set()
    cur = offset
    while True:
        if cur >= len(packet):
            raise ValueError("truncated DNS name")
        if cur in seen_offsets:
            raise ValueError("DNS name compression loop")
        seen_offsets.add(cur)
        length = packet[cur]
        if length == 0:
            if not jumped:
                end_offset = cur + 1
            break
        if (length & 0xC0) == 0xC0:
            if cur + 1 >= len(packet):
                raise ValueError("truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[cur + 1]
            if not jumped:
                end_offset = cur + 2
                jumped = True
            cur = ptr
            continue
        if length & 0xC0:
            raise ValueError(f"unsupported DNS label prefix 0x{length:02x}")
        cur += 1
        if cur + length > len(packet):
            raise ValueError("truncated DNS label")
        labels.append(escape_label(packet[cur : cur + length].decode("utf-8", errors="replace")))
        cur += length
    return ".".join(labels) + ".", end_offset


def _pack_rr(name: str, rtype: int, rclass: int, ttl: int, rdata: bytes) -> bytes:
    return (
        encode_dns_name(name)
        + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata))
        + rdata
    )


def _nsec_rdata(owner: str, types: tuple[int, ...]) -> bytes:
    """NSEC as mDNS uses it (RFC 6762 6.1): the owner itself as next name, window 0, its types."""
    nbytes = max(types) // 8 + 1
    bitmap = bytearray(nbytes)
    for t in types:
        bitmap[t // 8] |= 0x80 >> (t % 8)
    return encode_dns_name(owner) + bytes([0, nbytes]) + bytes(bitmap)


def build_ptr_query(service: str = SHARE_SERVICE, unicast_response: bool = False) -> bytes:
    """Build an mDNS PTR query packet for _airdrop._tcp.local."""
    return build_record_query(service, TYPE_PTR, unicast_response=unicast_response)


def build_record_query(name: str, qtype: int, unicast_response: bool = False) -> bytes:
    """Build an mDNS single-question query packet for any record type."""
    header = struct.pack("!HHHHHH", 0, 0x0000, 1, 0, 0, 0)
    qclass = CLASS_IN | (0x8000 if unicast_response else 0)
    question = encode_dns_name(name) + struct.pack("!HH", qtype, qclass)
    return header + question


def build_service_announcement(
    instance_id: str,
    host_label: str,
    ipv6: str,
    port: int,
    flags: int = DEFAULT_SHARE_FLAGS,
    ttl: int = 120,
    quic_instance: Optional[str] = None,
    quic_port: int = 0,
) -> bytes:
    """Build an mDNS response advertising _airdrop._tcp.local. (PTR+SRV+TXT+AAAA).

    With quic_instance and quic_port, also "<quic_instance>._asquic._udp.local." on the same
    host, as a Mac's receiver does (UUID instance, empty TXT)."""
    full_instance = f"{instance_id}.{SHARE_SERVICE}"
    host_fqdn = f"{host_label}.local."
    txt_entry = f"flags={flags}".encode("ascii")
    txt_rdata = bytes([len(txt_entry)]) + txt_entry
    srv_rdata = struct.pack("!HHH", 0, 0, port) + encode_dns_name(host_fqdn)
    aaaa_rdata = socket.inet_pton(socket.AF_INET6, ipv6)

    answers = b"".join(
        [
            _pack_rr(SHARE_SERVICE, TYPE_PTR, CLASS_IN, ttl, encode_dns_name(full_instance)),
            _pack_rr(full_instance, TYPE_SRV, CLASS_IN_FLUSH, ttl, srv_rdata),
            _pack_rr(full_instance, TYPE_TXT, CLASS_IN_FLUSH, ttl, txt_rdata),
            _pack_rr(host_fqdn, TYPE_AAAA, CLASS_IN_FLUSH, ttl, aaaa_rdata),
        ]
    )
    # What Apple hosts send with them: the host has no A record, the instance only SRV and TXT.
    # A Mac without these keeps asking for the A record and never connects.
    additional = b"".join(
        [
            _pack_rr(host_fqdn, TYPE_NSEC, CLASS_IN_FLUSH, ttl, _nsec_rdata(host_fqdn, (TYPE_AAAA,))),
            _pack_rr(full_instance, TYPE_NSEC, CLASS_IN_FLUSH, ttl,
                     _nsec_rdata(full_instance, (TYPE_TXT, TYPE_SRV))),
        ]
    )
    n_answers, n_additional = 4, 2
    if quic_instance and quic_port:
        q_full = f"{quic_instance}.{ASQUIC_SERVICE}"
        answers += b"".join([
            _pack_rr(ASQUIC_SERVICE, TYPE_PTR, CLASS_IN, ttl, encode_dns_name(q_full)),
            _pack_rr(q_full, TYPE_SRV, CLASS_IN_FLUSH, ttl,
                     struct.pack("!HHH", 0, 0, quic_port) + encode_dns_name(host_fqdn)),
            _pack_rr(q_full, TYPE_TXT, CLASS_IN_FLUSH, ttl, b"\x00"),
        ])
        additional += _pack_rr(q_full, TYPE_NSEC, CLASS_IN_FLUSH, ttl,
                               _nsec_rdata(q_full, (TYPE_TXT, TYPE_SRV)))
        n_answers, n_additional = 7, 3
    # QR=1, AA=1 -> 0x8400
    header = struct.pack("!HHHHHH", 0, 0x8400, 0, n_answers, 0, n_additional)
    return header + answers + additional


def parse_txt_record(rdata: bytes) -> dict[str, str]:
    """Parse RFC 6763 key=value TXT strings."""
    result: dict[str, str] = {}
    pos = 0
    while pos < len(rdata):
        slen = rdata[pos]
        pos += 1
        if pos + slen > len(rdata):
            break
        entry = rdata[pos : pos + slen].decode("utf-8", errors="replace")
        pos += slen
        if "=" in entry:
            k, v = entry.split("=", 1)
            result[k.lower()] = v
        elif entry:
            result[entry.lower()] = ""
    return result


@dataclass
class ParsedMdnsPacket:
    """Parsed mDNS questions and resource records."""

    is_response: bool
    questions: list[tuple[str, int]]
    ptrs: dict[str, list[tuple[str, int]]]
    srvs: dict[str, tuple[str, int, int]]
    txts: dict[str, tuple[dict[str, str], int]]
    aaaas: dict[str, tuple[str, int]]
    unicast_questions: list[tuple[str, int]] = field(default_factory=list)
    nsecs: dict[str, set[int]] = field(default_factory=dict)
    as_records: dict[str, tuple[str, int]] = field(default_factory=dict)
    # Names are compared in lower case; this is how the sender wrote those of its services
    spelling: dict[str, str] = field(default_factory=dict)


def parse_mdns_packet(packet: bytes) -> Optional[ParsedMdnsPacket]:
    """Decode an mDNS packet into structured PTR, SRV, TXT, and AAAA records."""
    if len(packet) < 12:
        return None
    _txid, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!HHHHHH", packet, 0)
    is_response = bool(flags & 0x8000)
    off = 12
    questions: list[tuple[str, int]] = []
    unicast_questions: list[tuple[str, int]] = []
    ptrs: dict[str, list[tuple[str, int]]] = {}
    srvs: dict[str, tuple[str, int, int]] = {}
    txts: dict[str, tuple[dict[str, str], int]] = {}
    aaaas: dict[str, tuple[str, int]] = {}
    as_records: dict[str, tuple[str, int]] = {}
    nsecs: dict[str, set[int]] = {}
    spelling: dict[str, str] = {}

    try:
        for _ in range(qdcount):
            qname, off = decode_dns_name(packet, off)
            if off + 4 > len(packet):
                return None
            qtype, qclass = struct.unpack_from("!HH", packet, off)
            off += 4
            entry = (qname.lower(), qtype)
            questions.append(entry)
            if qclass & 0x8000:
                unicast_questions.append(entry)

        for _ in range(ancount + nscount + arcount):
            name, off = decode_dns_name(packet, off)
            if off + 10 > len(packet):
                return None
            rtype, _rclass, ttl, rdlen = struct.unpack_from("!HHIH", packet, off)
            off += 10
            if off + rdlen > len(packet):
                return None
            rdata = packet[off : off + rdlen]
            rdata_start = off
            off += rdlen
            lname = name.lower()
            if rtype == TYPE_PTR:
                target, _ = decode_dns_name(packet, rdata_start)
                ptrs.setdefault(lname, []).append((target.lower(), ttl))
                spelling[target.lower()] = target
            elif rtype == TYPE_SRV and rdlen >= 6:
                _prio, _weight, port = struct.unpack_from("!HHH", packet, rdata_start)
                target, _ = decode_dns_name(packet, rdata_start + 6)
                srvs[lname] = (target.lower(), port, ttl)
                spelling[lname] = name
            elif rtype == TYPE_TXT:
                txts[lname] = (parse_txt_record(rdata), ttl)
            elif rtype == TYPE_AAAA and rdlen == 16:
                aaaas[lname] = (socket.inet_ntop(socket.AF_INET6, rdata), ttl)
            elif rtype == TYPE_A and rdlen == 4:
                as_records[lname] = (socket.inet_ntop(socket.AF_INET, rdata), ttl)
            elif rtype == TYPE_NSEC:
                _next, bm = decode_dns_name(packet, rdata_start)
                present: set[int] = set()
                while bm + 2 <= rdata_start + rdlen:
                    window, blen = packet[bm], packet[bm + 1]
                    for i, byte in enumerate(packet[bm + 2 : bm + 2 + blen]):
                        for bit in range(8):
                            if byte & (0x80 >> bit):
                                present.add(window * 256 + i * 8 + bit)
                    bm += 2 + blen
                nsecs[lname] = present
    except (ValueError, IndexError):
        return None

    return ParsedMdnsPacket(
        is_response=is_response,
        questions=questions,
        ptrs=ptrs,
        srvs=srvs,
        txts=txts,
        aaaas=aaaas,
        unicast_questions=unicast_questions,
        nsecs=nsecs,
        as_records=as_records,
        spelling=spelling,
    )


def extract_service_records(
    parsed: ParsedMdnsPacket,
    service_type: str,
    ifname: str = "awdl0",
    known_hosts: Optional[dict[str, str]] = None,
    known_ipv4: Optional[dict[str, str]] = None,
    known_srvs: Optional[dict[str, tuple[str, int]]] = None,
    known_txts: Optional[dict[str, dict[str, str]]] = None,
    known_spelling: Optional[dict[str, str]] = None,
) -> list[ServiceRecord]:
    """Assemble generic ServiceRecord objects for `service_type` from a packet + cache."""
    svc = service_type.lower()
    if not svc.endswith("."):
        svc += "."
    host_v6 = dict(known_hosts or {})
    for host, (ip, ttl) in parsed.aaaas.items():
        if ttl > 0:
            host_v6[host] = ip
    host_v4 = dict(known_ipv4 or {})
    for host, (ip, ttl) in parsed.as_records.items():
        if ttl > 0:
            host_v4[host] = ip
    srv_map: dict[str, tuple[str, int]] = dict(known_srvs or {})
    for svc_name, (host_name, port, ttl) in parsed.srvs.items():
        if ttl > 0 and port > 0:
            srv_map[svc_name] = (host_name, port)
        elif ttl == 0:
            srv_map.pop(svc_name, None)
    txt_cache: dict[str, dict[str, str]] = dict(known_txts or {})
    for svc_name, (txt_map, ttl) in parsed.txts.items():
        if ttl > 0:
            txt_cache[svc_name] = txt_map

    instances: set[str] = set()
    for target, ttl in parsed.ptrs.get(svc, []):
        if ttl > 0:
            instances.add(target)
    suffix = "." + svc
    for svc_name in srv_map:
        if svc_name.endswith(suffix):
            instances.add(svc_name)

    records: list[ServiceRecord] = []
    for full_name in instances:
        srv = srv_map.get(full_name)
        if not srv:
            continue
        host_name, port = srv
        ipv6 = host_v6.get(host_name, "")
        ipv4 = host_v4.get(host_name, "")
        if not ipv6 and not ipv4:
            continue
        written = parsed.spelling.get(full_name) or (known_spelling or {}).get(full_name, full_name)
        inst = unescape_label(written[:-len(suffix)])
        records.append(ServiceRecord(
            service_type=svc,
            instance=inst,
            full_name=full_name,
            host_name=host_name,
            port=port,
            ipv6=ipv6,
            ipv4=ipv4,
            txt=dict(txt_cache.get(full_name, {})),
            ifname=ifname,
        ))
    return records


def extract_share_peers(
    parsed: ParsedMdnsPacket,
    ifname: str = "awdl0",
    known_hosts: Optional[dict[str, str]] = None,
    known_srvs: Optional[dict[str, tuple[str, int]]] = None,
    known_txts: Optional[dict[str, dict[str, str]]] = None,
) -> list[SharePeer]:
    """Assemble SharePeer objects from a parsed mDNS packet plus cached records."""
    host_ips = dict(known_hosts or {})
    for host, (ip, ttl) in parsed.aaaas.items():
        if ttl > 0:
            host_ips[host] = ip

    srv_map: dict[str, tuple[str, int]] = dict(known_srvs or {})
    for svc_name, (host_name, port, ttl) in parsed.srvs.items():
        if ttl > 0 and port > 0:
            srv_map[svc_name] = (host_name, port)
        elif ttl == 0:
            srv_map.pop(svc_name, None)

    txt_cache: dict[str, dict[str, str]] = dict(known_txts or {})
    for svc_name, (txt_map, ttl) in parsed.txts.items():
        if ttl > 0:
            txt_cache[svc_name] = txt_map

    peers: list[SharePeer] = []
    service_instances: set[str] = set()
    for target, ttl in parsed.ptrs.get(SHARE_SERVICE, []):
        if ttl > 0:
            service_instances.add(target)
    for svc_name in srv_map:
        if svc_name.endswith("." + SHARE_SERVICE):
            service_instances.add(svc_name)

    for svc_name in service_instances:
        srv = srv_map.get(svc_name)
        if not srv:
            continue
        host_name, port = srv
        ipv6 = host_ips.get(host_name)
        if not ipv6:
            continue
        txt_map = txt_cache.get(svc_name, {})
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


@dataclass
class _Extra:
    """A service of ours besides the file sharing one, and how to announce it."""

    service_type: str
    full_name: str  # these two in lower case, as questions are compared
    host: str
    build: Callable[..., bytes]


class LinkLocalMdns:
    """Background IPv6 link-local mDNS advertiser and browser bound to one interface."""

    def __init__(
        self,
        ifname: str,
        instance_id: Optional[str] = None,
        host_label: Optional[str] = None,
        ipv6: Optional[str] = None,
        port: int = 0,
        flags: int = DEFAULT_SHARE_FLAGS,
        on_peer: Optional[Callable[[SharePeer], None]] = None,
        reannounce_interval: float = 15.0,
        on_source: Optional[Callable[[str], None]] = None,
        quic_instance: Optional[str] = None,
        quic_port: int = 0,
        browse_services: tuple[str, ...] = (),
        on_service: Optional[Callable[[ServiceRecord], None]] = None,
        on_peer_gone: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.on_peer_gone = on_peer_gone
        self.quic_instance = quic_instance
        self.quic_port = quic_port
        self.browse_services = tuple(s.lower() if s.endswith(".") else f"{s.lower()}." for s in browse_services)
        self.on_service = on_service
        self.ifname = ifname
        self.ifindex = socket.if_nametoindex(ifname)
        self.instance_id = instance_id
        self.host_label = host_label
        self.ipv6 = ipv6
        self.port = port
        self.flags = flags
        self.on_peer = on_peer
        self.on_source = on_source
        self._sources: set[str] = set()
        self.reannounce_interval = reannounce_interval
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._hosts: dict[str, str] = {}
        self._hosts_v4: dict[str, str] = {}
        self._srvs: dict[str, tuple[str, int]] = {}
        self._txts: dict[str, dict[str, str]] = {}
        self._peers: dict[str, SharePeer] = {}
        self._services: dict[str, ServiceRecord] = {}
        self._expires: dict[tuple[str, str], float] = {}  # (kind, name) -> monotonic
        self._next_sweep = 0.0
        self._spelling: dict[str, str] = {}  # of the names in _srvs
        self._extras: list[_Extra] = []
        self._last_announce = 0.0
        self._pktinfo_enabled = False

    def start(self) -> None:
        """Open the IPv6 multicast socket and start receiving/answering."""
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if hasattr(socket, "IPV6_RECVPKTINFO"):
            try:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
                self._pktinfo_enabled = True
            except OSError:
                self._pktinfo_enabled = False
        sock.bind(("::", MDNS_PORT))
        mreq = socket.inet_pton(socket.AF_INET6, MDNS_IPV6_GROUP) + struct.pack("@I", self.ifindex)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, struct.pack("@I", self.ifindex))
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
        sock.settimeout(0.5)
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name=f"mdns-{self.ifname}", daemon=True)
        self._thread.start()
        self.announce_burst(count=2, interval=0.2)

    def _can_advertise(self) -> bool:
        return bool(self.instance_id and self.host_label and self.ipv6 and self.port)

    def _announces(self) -> bool:
        return self._can_advertise() or bool(self._extras)

    def _announcements(self, ttl: int = 120) -> list[bytes]:
        """Everything we announce; with ttl 0, the goodbye of it all."""
        packets = [self._build_announcement(ttl=ttl)] if self._can_advertise() else []
        with self._lock:
            extras = list(self._extras)
        return packets + [e.build(ttl=ttl) for e in extras]

    def _build_announcement(self, ttl: int = 120) -> bytes:
        return build_service_announcement(
            instance_id=self.instance_id or "",
            host_label=self.host_label or "",
            ipv6=self.ipv6 or "::1",
            port=self.port,
            flags=self.flags,
            ttl=ttl,
            quic_instance=self.quic_instance,
            quic_port=self.quic_port,
        )

    def register_service(
        self,
        service_type: str,
        instance_name: str,
        port: int,
        txt: Optional[dict[str, str]] = None,
        ipv4: Optional[str] = None,
    ) -> None:
        """Register an additional DNS-SD service to advertise on this link."""
        svc = service_type.lower() if service_type.endswith(".") else f"{service_type.lower()}."
        host = self.host_label or socket.gethostname().split(".")[0]
        build = partial(
            build_generic_service_announcement,
            service_type=svc, instance_name=instance_name, host_label=host,
            ipv6=self.ipv6 or "::1", port=port, txt=txt, ipv4=ipv4,
        )
        pkt = build()  # raises here, not later in the responder, if it can't be announced
        extra = _Extra(svc, f"{escape_label(instance_label(instance_name))}.{svc}".lower(),
                       f"{host}.local.".lower(), build)
        with self._lock:
            self._extras = [e for e in self._extras if e.full_name != extra.full_name] + [extra]
        if self._sock is not None:
            self._send_multicast(pkt)

    def services(self, service_type: Optional[str] = None) -> list[ServiceRecord]:
        """Return currently discovered generic DNS-SD service records."""
        with self._lock:
            vals = list(self._services.values())
        if service_type is None:
            return vals
        want = service_type.lower() if service_type.endswith(".") else f"{service_type.lower()}."
        return [r for r in vals if r.service_type == want]

    def announce(self, ttl: int = 120, unicast_to: Optional[tuple] = None) -> None:
        """Broadcast (or unicast-reply) the announcement of our services."""
        for pkt in self._announcements(ttl):
            if unicast_to is not None:
                self._send(pkt, (unicast_to[0], unicast_to[1], 0, self.ifindex))
            self._send_multicast(pkt)
        self._last_announce = time.monotonic()

    def _answer(self, unicast_to: Optional[tuple]) -> None:
        """Answer a question: multicast, unless we have just done so."""
        if time.monotonic() - self._last_announce >= ANSWER_INTERVAL:
            self.announce(unicast_to=unicast_to)
        elif unicast_to is not None:
            for pkt in self._announcements():
                self._send(pkt, (unicast_to[0], unicast_to[1], 0, self.ifindex))

    def announce_burst(self, count: int = 3, interval: float = 0.25) -> None:
        """Send a short burst of mDNS announcements (e.g. on startup or BLE wake)."""
        if self._sock is None or not self._announces():
            return
        for idx in range(max(1, count)):
            if idx and self._stop.wait(interval):
                return
            self.announce()

    def send_query(self, service: str = SHARE_SERVICE) -> None:
        """Send an mDNS PTR query for _airdrop._tcp.local. (or another service)."""
        self._send_multicast(build_ptr_query(service))

    def asquic_endpoints(self, host: Optional[str] = None) -> list[tuple[str, str, int]]:
        """(instance, SRV host, port) of every _asquic._udp service heard, or of one host's."""
        with self._lock:
            out = [(name.removesuffix("." + ASQUIC_SERVICE), h, port)
                   for name, (h, port) in self._srvs.items() if name.endswith("." + ASQUIC_SERVICE)]
        if host is not None:
            want = host.rstrip(".").lower()
            out = [e for e in out if e[1].rstrip(".").lower() == want]
        return out

    def _send(self, payload: bytes, addr: tuple) -> None:
        sock = self._sock  # stop() clears it from another thread
        if sock is None:
            return
        try:
            sock.sendto(payload, addr)
        except OSError as exc:
            LOG.debug("mDNS send to %s on %s failed: %s", addr[0], self.ifname, exc)

    def _send_multicast(self, payload: bytes) -> None:
        self._send(payload, (MDNS_IPV6_GROUP, MDNS_PORT, 0, self.ifindex))

    def peers(self) -> list[SharePeer]:
        """Return currently discovered peers."""
        with self._lock:
            return list(self._peers.values())

    def stop(self) -> None:
        """Send goodbye (TTL=0) if advertising and close the socket."""
        if self._announces():
            self.announce(ttl=0)
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _note_source(self, src_addr: tuple) -> None:
        """Hand every new sender on the link to on_source once (a peer's first packet is mDNS)."""
        if not self.on_source or not src_addr:
            return
        ip = str(src_addr[0]).split("%", 1)[0].lower()
        if not ip.startswith("fe80:") or ip in self._sources:
            return
        if len(self._sources) >= MAX_RECORDS:
            self._sources.clear()
        self._sources.add(ip)
        try:
            self.on_source(ip)
        except Exception as exc:  # noqa: BLE001 - a helper must not stop the responder
            LOG.debug("mDNS source hook failed for %s: %s", ip, exc)

    def _recv_packet(self) -> Optional[tuple[bytes, tuple]]:
        sock = self._sock
        assert sock is not None
        if self._pktinfo_enabled:
            data, ancdata, _flags, addr = sock.recvmsg(9000, 1024)
            pkt_ifindex = 0
            for cmsg_level, cmsg_type, cmsg_data in ancdata:
                if (
                    cmsg_level == socket.IPPROTO_IPV6
                    and cmsg_type == getattr(socket, "IPV6_PKTINFO", -1)
                    and len(cmsg_data) >= 20
                ):
                    pkt_ifindex = struct.unpack_from("@I", cmsg_data, 16)[0]
                    break
            if pkt_ifindex and pkt_ifindex != self.ifindex:
                return None
            return data, addr
        data, addr = sock.recvfrom(9000)
        return data, addr

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                if (
                    self._announces()
                    and self.reannounce_interval > 0
                    and time.monotonic() - self._last_announce >= self.reannounce_interval
                ):
                    self.announce()
                self._sweep()
                pkt = self._recv_packet()
            except socket.timeout:
                continue
            except Exception as exc:
                # The interface went down (a sleep, a driver restart) or the like: it may come back
                if not self._stop.wait(1.0):
                    LOG.debug("mDNS receive on %s: %s", self.ifname, exc)
                continue
            if pkt is None:
                continue
            try:
                self._handle_packet(*pkt)
            except Exception as exc:  # whatever a stranger sends must not end the responder
                LOG.debug("mDNS packet from %s: %s", pkt[1][0] if pkt[1] else "?", exc)

    # ------------------------------------------------------------- the cache

    def _keep(self, kind: str, store: dict, name: str, value, ttl: int) -> None:
        """Store a record until its TTL runs out; with TTL 0 (a goodbye) drop it. Under the lock."""
        if ttl <= 0:
            store.pop(name, None)
            self._expires.pop((kind, name), None)
        elif name in store or len(store) < MAX_RECORDS:
            store[name] = value
            self._expires[(kind, name)] = time.monotonic() + min(ttl, 4500)

    def _sweep(self) -> None:
        """Forget the records that ran out, and the peers and services that stood on them."""
        now = time.monotonic()
        if now < self._next_sweep:
            return
        self._next_sweep = now + 2.0
        stores = {"host": self._hosts, "host4": self._hosts_v4, "srv": self._srvs, "txt": self._txts}
        gone: list[str] = []
        with self._lock:
            for key in [k for k, until in self._expires.items() if until <= now]:
                self._expires.pop(key, None)  # gone already if its service was dropped just now
                stores[key[0]].pop(key[1], None)
                if key[0] == "srv":
                    gone += self._forget_locked(key[1])
        self._tell_gone(gone)

    def _forget_locked(self, svc_name: str) -> list[str]:
        """Drop a service instance; the instance ID in a list if it was a peer of ours."""
        self._srvs.pop(svc_name, None)
        self._spelling.pop(svc_name, None)
        self._expires.pop(("srv", svc_name), None)
        self._txts.pop(svc_name, None)
        self._expires.pop(("txt", svc_name), None)
        self._services.pop(svc_name, None)
        inst = svc_name.removesuffix("." + SHARE_SERVICE)
        return [inst] if self._peers.pop(inst, None) is not None else []

    def _tell_gone(self, instances: list[str]) -> None:
        if self.on_peer_gone is not None:
            for inst in instances:
                self.on_peer_gone(inst)

    def _heard_in(self, parsed: ParsedMdnsPacket, src_ip: str) -> set[str]:
        """The service instances this packet speaks for (under the lock): the ones it names, and
        those of the hosts it names or comes from. The cache holds others too; that they are in it
        says nothing about whether they are still there."""
        names = {target for targets in parsed.ptrs.values() for target, ttl in targets if ttl > 0}
        names |= {n for n, (_h, _p, ttl) in parsed.srvs.items() if ttl > 0}
        names |= {n for n, (_t, ttl) in parsed.txts.items() if ttl > 0}
        hosts = {h for h, (_ip, ttl) in parsed.aaaas.items() if ttl > 0}
        hosts |= {h for h, (_ip, ttl) in parsed.as_records.items() if ttl > 0}
        hosts |= {h for h, ip in self._hosts.items() if ip == src_ip}
        names |= {n for n, (h, _p) in self._srvs.items() if h in hosts}
        return names

    # ------------------------------------------------------------ one packet

    def _reply_if_asked(self, parsed: ParsedMdnsPacket, src_addr: tuple) -> None:
        with self._lock:
            wanted = {n for e in self._extras for n in (e.service_type, e.full_name, e.host)}
        if self._can_advertise():
            wanted |= {SHARE_SERVICE, f"{self.instance_id}.{SHARE_SERVICE}".lower(),
                       f"{self.host_label}.local.".lower()}
            if self.quic_instance and self.quic_port:
                wanted |= {ASQUIC_SERVICE, f"{self.quic_instance}.{ASQUIC_SERVICE}".lower()}
        # A and NSEC too: the answer carries the NSEC that says there is no A record
        types = (TYPE_PTR, TYPE_SRV, TYPE_TXT, TYPE_AAAA, TYPE_A, TYPE_NSEC, TYPE_ANY)

        def ours(questions: list[tuple[str, int]]) -> bool:
            return any(qname in wanted and qtype in types for qname, qtype in questions)

        if ours(parsed.questions):
            self._answer(src_addr if ours(parsed.unicast_questions) else None)

    def _handle_packet(self, data: bytes, src_addr: tuple) -> None:
        self._note_source(src_addr)
        parsed = parse_mdns_packet(data)
        if not parsed:
            return
        self._reply_if_asked(parsed, src_addr)
        src_ip = str(src_addr[0]).split("%", 1)[0].lower() if src_addr else ""
        questions: list[tuple[str, int]] = []
        gone: list[str] = []
        found_services: list[ServiceRecord] = []
        with self._lock:
            for host, (ip, ttl) in parsed.aaaas.items():
                self._keep("host", self._hosts, host, ip, ttl)
            for host, (ip, ttl) in parsed.as_records.items():
                self._keep("host4", self._hosts_v4, host, ip, ttl)
            for svc_name, (host_name, port, ttl) in parsed.srvs.items():
                if ttl == 0:
                    gone += self._forget_locked(svc_name)
                elif port > 0:
                    self._keep("srv", self._srvs, svc_name, (host_name, port), ttl)
                    if svc_name in self._srvs:
                        self._spelling[svc_name] = parsed.spelling[svc_name]
                    if host_name not in self._hosts and host_name not in self._hosts_v4:
                        questions.append((host_name, TYPE_AAAA))
            for svc_name, (txt_map, ttl) in parsed.txts.items():
                self._keep("txt", self._txts, svc_name, txt_map, ttl)
            for svc_t in (SHARE_SERVICE, ASQUIC_SERVICE) + self.browse_services:
                for target, ttl in parsed.ptrs.get(svc_t, []):
                    if ttl == 0:
                        gone += self._forget_locked(target)
                    elif target not in self._srvs:
                        questions += [(target, TYPE_SRV), (target, TYPE_TXT)]
            heard = self._heard_in(parsed, src_ip)
            found = [
                peer for peer in extract_share_peers(
                    parsed,
                    ifname=self.ifname,
                    known_hosts=self._hosts,
                    known_srvs=self._srvs,
                    known_txts=self._txts,
                ) if peer.service_name in heard and peer.instance_id != self.instance_id
                # Not in the cache (it was full): nothing would ever expire it
                and peer.service_name in self._srvs
            ]
            for peer in found:
                self._peers[peer.instance_id] = peer
            for svc_t in self.browse_services:
                for rec in extract_service_records(
                    parsed,
                    service_type=svc_t,
                    ifname=self.ifname,
                    known_hosts=self._hosts,
                    known_ipv4=self._hosts_v4,
                    known_srvs=self._srvs,
                    known_txts=self._txts,
                    known_spelling=self._spelling,
                ):
                    if rec.full_name in heard and rec.full_name in self._srvs:
                        self._services[rec.full_name] = rec
                        found_services.append(rec)
        for name, qtype in questions[:16]:
            try:
                self._send_multicast(build_record_query(name, qtype))
            except ValueError:  # a name we could read but not write back
                continue
        self._tell_gone(gone)
        if self.on_peer:
            for peer in found:
                self.on_peer(peer)
        if self.on_service:
            for rec in found_services:
                self.on_service(rec)
