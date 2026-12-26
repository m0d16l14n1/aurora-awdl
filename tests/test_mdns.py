# SPDX-License-Identifier: GPL-2.0-only
"""What this computer announces about its services, and the names of those of others."""

from __future__ import annotations

import socket
import struct
import unittest
from unittest import mock

from aurora_awdl.mdns import (
    AIRPLAY_SERVICE,
    TYPE_AAAA,
    LinkLocalMdns,
    build_generic_service_announcement,
    build_ptr_query,
    build_record_query,
    decode_dns_name,
    encode_dns_name,
    instance_label,
    parse_mdns_packet,
)

FROM = ("fe80::1", 5353, 0, 1)


class NamesOnTheWire(unittest.TestCase):
    def test_a_dot_in_a_label_stays_in_it(self) -> None:
        for label in ("Air 15.3", "a\\b", "...", "x.", "Küche"):
            wire = bytes([len(label.encode())]) + label.encode() + b"\x05local\x00"
            name, end = decode_dns_name(wire, 0)
            self.assertEqual((encode_dns_name(name), end), (wire, len(wire)), label)
        self.assertEqual(encode_dns_name("a.local."), encode_dns_name("a.local"))
        for bad in ("", ".", "a..b", "a.b..", "x" * 64):
            with self.assertRaises(ValueError, msg=repr(bad)):
                encode_dns_name(bad)

    def test_any_computer_name_makes_one_label(self) -> None:
        self.assertEqual(instance_label("  Air\t15 "), "Air 15")
        self.assertEqual(instance_label(" \n "), "Linux")
        long = instance_label("é" * 40)
        self.assertEqual(long, "é" * 31)  # 63 bytes would end inside a letter
        self.assertEqual(len(instance_label("x" * 300)), 63)


class Announcements(unittest.TestCase):
    def setUp(self) -> None:
        self.mdns = LinkLocalMdns(ifname="lo", host_label="aurora", ipv6="fe80::2",
                                  browse_services=(AIRPLAY_SERVICE,))
        self.sent: list = []
        self.mdns._send = lambda payload, addr: self.sent.append(parse_mdns_packet(payload))
        self.mdns._sock = mock.Mock()

    def announced(self, name: str) -> list[tuple[str, int]]:
        self.sent.clear()
        self.mdns.register_service(AIRPLAY_SERVICE, name, 7000)
        return self.sent[0].ptrs[AIRPLAY_SERVICE]

    def test_names_that_used_to_fail(self) -> None:
        self.assertEqual(self.announced("Air 15.3"), [("air 15\\.3._airplay._tcp.local.", 120)])
        for name in ("x" * 200, "", "a..b", "dot.", "back\\slash"):
            self.assertEqual(len(self.announced(name)), 1, name)

    def test_goodbye(self) -> None:
        self.mdns.register_service(AIRPLAY_SERVICE, "Air", 7000)
        self.sent.clear()
        self.mdns.stop()
        self.assertEqual([p.ptrs[AIRPLAY_SERVICE] for p in self.sent], [[("air._airplay._tcp.local.", 0)]])
        self.assertEqual([ttl for _h, _p, ttl in self.sent[0].srvs.values()], [0])

    def test_announced_again_without_file_sharing(self) -> None:
        self.mdns.register_service(AIRPLAY_SERVICE, "Air", 7000)
        self.sent.clear()
        self.mdns.announce_burst(count=2, interval=0)
        self.assertEqual(len(self.sent), 2)

    def test_answers_for_its_host_too(self) -> None:
        self.mdns.register_service(AIRPLAY_SERVICE, "Air 15.3", 7000)
        for query in (build_ptr_query(AIRPLAY_SERVICE), build_record_query("aurora.local.", TYPE_AAAA),
                      build_record_query("Air 15\\.3." + AIRPLAY_SERVICE, 33)):
            self.sent.clear()
            self.mdns._last_announce = 0.0
            self.mdns._handle_packet(query, FROM)
            self.assertEqual(len(self.sent), 1)
        self.sent.clear()
        self.mdns._last_announce = 0.0
        self.mdns._handle_packet(build_record_query("other.local.", TYPE_AAAA), FROM)
        self.assertEqual(self.sent, [])

    def test_names_are_shown_as_they_are_written(self) -> None:
        def heard(ttl: int = 120, name: str = "Living Room 2.0") -> list[str]:
            self.mdns._handle_packet(build_generic_service_announcement(
                "_AirPlay._tcp.local.", name, "Apple-TV", "fe80::3", 7000, ttl=ttl), FROM)
            return [r.instance for r in self.mdns.services(AIRPLAY_SERVICE)]

        self.assertEqual(heard(), ["Living Room 2.0"])
        # Its address alone, later: the name is remembered
        host = encode_dns_name("apple-tv.local.")
        address = struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0) + host + struct.pack(
            "!HHIH", TYPE_AAAA, 1, 120, 16) + socket.inet_pton(socket.AF_INET6, "fe80::3")
        self.mdns._handle_packet(address, FROM)
        self.assertEqual([r.instance for r in self.mdns.services()], ["Living Room 2.0"])
        self.assertEqual(heard(name="LIVING room 2.0"), ["LIVING room 2.0"])  # the same service
        self.assertEqual(heard(ttl=0), [])
        self.assertEqual(self.mdns._spelling, {})


if __name__ == "__main__":
    unittest.main()
