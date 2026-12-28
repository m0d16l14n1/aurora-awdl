# SPDX-License-Identifier: GPL-2.0-only
"""Asking the local network for one kind of service, and reading the answers (RFC 6762 and 6763)."""

from __future__ import annotations

import socket
import struct
from typing import Dict, List, Tuple

GROUP, PORT = "ff02::fb", 5353
A, PTR, TXT, SRV = 1, 12, 16, 33
Name = Tuple[str, ...]  # its labels. They are compared in lower case.


class Service:
    def __init__(self, name: str, port: int, ipv4: str, txt: Dict[str, str]) -> None:
        self.name, self.port, self.ipv4, self.txt = name, port, ipv4, txt


def _labels(service: str) -> Name:
    return tuple(service.lower().rstrip(".").split("."))


def query(service: str) -> bytes:
    """Who offers this? The answer is to come to us alone."""
    name = b"".join(bytes([len(raw)]) + raw for raw in (label.encode("utf-8") for label in _labels(service)))
    return struct.pack("!6H", 0, 0, 1, 0, 0, 0) + name + b"\0" + struct.pack("!2H", PTR, 0x8001)


def _name(packet: bytes, at: int) -> Tuple[Name, int]:
    """The name there, and where it ends. Every pointer has to lead further back, so it comes to an end."""
    labels: List[str] = []
    end, low = -1, at
    while packet[at]:
        n = packet[at]
        if n >= 0xC0:
            end = at + 2 if end < 0 else end
            at = (n & 0x3F) << 8 | packet[at + 1]
            if at >= low:
                raise ValueError("a name that leads to itself")
            low = at
        elif n < 0x40 and at + n + 1 < len(packet):
            labels.append(packet[at + 1:at + 1 + n].decode("utf-8", "replace"))
            at += n + 1
        else:
            raise ValueError("a broken name")
    return tuple(labels), at + 1 if end < 0 else end


def _txt(raw: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    while raw:
        key, _, value = raw[1:1 + raw[0]].decode("utf-8", "replace").partition("=")
        raw = raw[1 + raw[0]:]
        if key:
            out.setdefault(key.lower(), value)
    return out


def services(packet: bytes, service: str) -> List[Service]:
    """Those of this kind that the packet tells of, complete with port and host. None if it is broken."""
    try:
        return _services(packet, _labels(service))
    except (IndexError, ValueError, struct.error):
        return []


def _services(packet: bytes, kind: Name) -> List[Service]:
    _id, flags, questions, *counts = struct.unpack_from("!6H", packet)
    if not flags & 0x8000:
        return []
    at = 12
    for _ in range(questions):
        at = _name(packet, at)[1] + 4
    names: Dict[Name, str] = {}
    hosts: Dict[Name, Tuple[Name, int]] = {}
    texts: Dict[Name, Dict[str, str]] = {}
    ipv4: Dict[Name, str] = {}
    for _ in range(sum(counts)):
        written, at = _name(packet, at)
        what, _class, ttl, size = struct.unpack_from("!2HIH", packet, at)
        start, at = at + 10, at + 10 + size
        if at > len(packet):
            raise ValueError("it is cut off")
        name = tuple(label.lower() for label in written)
        if not ttl:  # it goes away
            continue
        if what == SRV:
            port, = struct.unpack_from("!H", packet, start + 4)
            hosts[name] = tuple(label.lower() for label in _name(packet, start + 6)[0]), port
            names[name] = written[0] if written else ""
        elif what == TXT:
            texts[name] = _txt(packet[start:at])
        elif what == A and size == 4:
            ipv4[name] = socket.inet_ntoa(packet[start:at])
    return [Service(names[name], port, ipv4.get(host, ""), texts.get(name, {}))
            for name, (host, port) in hosts.items() if port and name[1:] == kind]
