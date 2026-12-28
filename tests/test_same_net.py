# SPDX-License-Identifier: GPL-2.0-only
"""The service in Rust against the Python version, as test_same.py: what goes over the network."""

import ipaddress
import random
import struct
import unittest
from unittest import mock

from aurora_awdl import awdl, ble, mdns
from tests.test_same import ALPHABET, PROBE, ROUNDS, SEED, Probe

SERVICES = (mdns.SHARE_SERVICE, mdns.ASQUIC_SERVICE, mdns.AIRPLAY_SERVICE, mdns.HANDOFF_SERVICE)


@unittest.skipUnless(PROBE, "the probe is not built")
class SameNet(unittest.TestCase):
    maxDiff = 8000

    @classmethod
    def setUpClass(cls):
        cls.probe = Probe()

    @classmethod
    def tearDownClass(cls):
        cls.probe.close()

    def setUp(self):
        self.rnd = random.Random(f"{SEED} {self.id()}")
        self.addCleanup(lambda: self._outcome.success or print(f"SAME_SEED={SEED}"))

    def text(self, longest=30):
        return "".join(self.rnd.choice(ALPHABET) for _ in range(self.rnd.randrange(longest)))

    def both(self, python, op, **args):
        try:
            want = python()
        except ValueError:
            with self.assertRaises(ValueError, msg=(op, args)):
                self.probe(op, **args)
            return None
        self.assertEqual(self.probe(op, **args), want, (op, args))
        return want

    # ------------------------------------------------------------ AWDL's own frames

    def test_addresses(self):
        for _ in range(100 * ROUNDS):
            mac = ":".join(f"{self.rnd.randrange(256):02x}" for _ in range(6))
            self.both(lambda: [(ip := awdl.mac_to_eui64_link_local(mac)), awdl.ipv6_eui64_to_mac(ip)], "link_local", mac=mac)

    def test_names_in_frames(self):
        r = self.rnd
        for _ in range(300 * ROUNDS):
            labels = [r.choice(("a", "_airdrop", "x" * 63, "é", "", "x" * 64, "Air")) for _ in range(r.randrange(4))]
            name = ".".join(labels) + r.choice(("", ".", "._tcp.local.", "._udp.local", ".local.", "_tcp.local.", ".example."))
            self.both(lambda: [(raw := awdl._encode_awdl_dns_name(name)).hex(), awdl.decode_awdl_dns_name(raw)], "tlv_name", name=name)
            raw = b"".join(r.choice((b"\x01a", b"\x05hello", b"\xc0\x0c", b"\xc0\x15", b"\xc0\x17", b"\xc0\x99", b"\xc0", b"\0",
                                     b"\x02\xff\xfe", b"\x40zz", b"\x3f")) for _ in range(r.randrange(6)))
            self.both(lambda: awdl.decode_awdl_dns_name(raw), "tlv_read_name", data=raw.hex())

    def test_our_services_in_frames(self):
        r = self.rnd
        for _ in range(100 * ROUNDS):
            host = r.choice(("aurora", "a", "Nick-s-MacBook-Air", "x" * 63))
            quic = r.choice((None, "5B1E7A3C-1111-2222-3333-444455556666"))
            port, flags = r.randrange(1, 65536), r.randrange(1 << 16)
            self.both(lambda: awdl.build_share_service_tlvs("a1b2c3d4e5f6", host, port, flags, quic).hex(),
                      "tlvs", instance="a1b2c3d4e5f6", host=host, port=port, flags=flags, quic=quic)

    def test_what_the_driver_heard(self):
        r, name = self.rnd, awdl._encode_awdl_dns_name
        for _ in range(100 * ROUNDS):
            lines = []
            for _ in range(r.randrange(12)):
                mac = r.choice(("02:00:5e:00:00:01", "02:00:5E:00:00:02", "02:00:5e:00:00", "nonsense"))
                own = r.choice(("one", "two", "Three")) + "." + r.choice((mdns.SHARE_SERVICE, mdns.SHARE_SERVICE, "_x._tcp.local."))
                kind, data = r.choice((
                    (12, name(own)), (12, b""), (33, struct.pack("!HHH", 0, 0, r.choice((0, 8770))) + r.choice((b"", b"\0", name("Host.local.")))),
                    (33, b"\0\0"), (16, r.choice((b"\x09flags=123", b"\x0cflags=0x3fb", b"\x07flags=x", b"", b"\x40a")))))
                of = r.choice((mdns.SHARE_SERVICE, own, own)) if kind == 12 else own
                raw = r.choice((name(of).hex(), name(of).hex(), name(of).hex(), "", "zz"))
                lines.append(r.choice(("", "x ")) + f"mac={mac} arpa={r.choice(('-', 'mac', ''))} type={kind} name={raw} rdata={data.hex()}")
            text = "\n".join(lines) + r.choice(("", "\n", "\n\nend\n"))
            self.both(lambda: [[p.instance_id, p.service_name, p.host_name, p.ipv6, p.port, p.flags, p.ifname]
                               for p in awdl.parse_awdl_services(text)], "tlv_peers", text=text)
            text = "\n".join(r.choice(("", "seq ", " ")) + r.choice(("02:00:5e:00:00:01", "02:00:5e:00:00:02", "ff:ff:ff:ff:ff:ff", "6,6,6"))
                             + r.choice(("", " ring=2", "x", " age_ms=12", " age_ms=30001 differs", " a age_ms=30000 b", " age_ms=")) for _ in range(6))
            self.both(lambda: awdl.parse_awdl_link_peers(text), "link_peers", text=text)

    # ------------------------------------------------------------ mDNS

    def test_dns_names(self):
        for _ in range(400 * ROUNDS):
            t = self.text(80)
            self.both(lambda: mdns.instance_label(t), "instance_label", name=t)
            self.both(lambda: [mdns.escape_label(t), mdns.unescape_label(t)], "escape", text=t)
            for name in (t, mdns.escape_label(t) + ".local.", t + ".", "a." + t + ".b"):
                self.both(lambda: mdns.encode_dns_name(name).hex(), "dns_name", name=name)
        for name in ("", ".", "a", "a.", "a..", ".a", "a\\", "a\\.", "\\\\.", "x" * 63, "x" * 64, "é" * 32):
            self.both(lambda: mdns.encode_dns_name(name).hex(), "dns_name", name=name)

    def ip(self):
        return str(ipaddress.IPv6Address((0xFE80 << 112) + self.rnd.randrange(1, 1 << 64)))

    def test_what_we_announce(self):
        r = self.rnd
        for _ in range(100 * ROUNDS):
            ip, port, ttl = self.ip(), r.randrange(1, 65536), r.choice((0, 120))
            quic = ("5b1e7a3c-1111-2222-3333-444455556666", r.randrange(1, 65536)) if r.random() < .5 else None
            flags = r.randrange(1 << 16)
            self.both(lambda: mdns.build_service_announcement(
                "a1b2c3d4e5f6", "aurora", ip, port, flags=flags, ttl=ttl,
                quic_instance=quic and quic[0], quic_port=quic[1] if quic else 0).hex(),
                "announcement", ttl=ttl, service={
                    "type": mdns.SHARE_SERVICE, "instance": "a1b2c3d4e5f6", "host": "aurora.local.", "ipv6": ip, "port": port,
                    "txt": {"flags": str(flags)}, **({"quic": quic} if quic else {})})
            name, ipv4 = self.text(80), r.choice((None, "192.168.1.7"))
            txt = {f"k{i}": r.choice(("", "v", "x" * 300, "é" * 9)) for i in range(r.randrange(4))}
            self.both(lambda: mdns.build_generic_service_announcement(
                mdns.AIRPLAY_SERVICE, name, "aurora", ip, port, txt=txt, ttl=ttl, ipv4=ipv4).hex(),
                "announcement", ttl=ttl, service={
                    "type": mdns.AIRPLAY_SERVICE, "instance": mdns.escape_label(mdns.instance_label(name)),
                    "host": "aurora.local.", "ipv6": ip, "ipv4": ipv4 or "", "port": port, "txt": txt})
            self.both(lambda: mdns.build_record_query("x.local.", port).hex(), "query", name="x.local.", type=port)

    def packet(self, response=None):
        """What a few devices could send, with the names cut short by pointers as real ones do"""
        r = self.rnd
        out, seen = bytearray(12), {}
        hosts = ["mac.local.", "iPhone.local.", "Air\\.5.local."]
        names = [f"{i}.{s}" for s in SERVICES for i in ("a1b2c3d4e5f6", "0011aabbccdd", "Büro Mac", "Air 15\\.3")]
        case = lambda n: n.upper() if r.random() < .1 else n

        def name(n):
            labels = [bytes([len(x)]) + x for x in self.labels(n)]
            data = bytearray()
            for i in range(len(labels)):
                rest = tuple(labels[i:])
                if rest in seen and r.random() < .8:
                    return bytes(data) + struct.pack("!H", 0xC000 | seen[rest])
                if len(out) + len(data) < 0x3000:
                    seen.setdefault(rest, None)
                    if seen[rest] is None:
                        new.append((rest, len(data)))
                data += labels[i]
            return bytes(data) + b"\0"

        def put(n):
            new.clear()
            at, raw = len(out), name(n)
            for rest, off in new:
                seen[rest] = at + off
            out.extend(raw)

        new, nq = [], r.choice((0, 0, 1, 3))
        for _ in range(nq):
            put(case(r.choice([*SERVICES, *names, *hosts, "aurora.local.", f"c0ffee.{mdns.SHARE_SERVICE}"])))
            out.extend(struct.pack("!HH", r.choice((1, 12, 16, 28, 33, 47, 255, 65)), r.choice((1, 0x8001))))
        nr = r.randrange(0, 8)
        for _ in range(nr):
            kind = r.choice((1, 12, 12, 16, 28, 28, 33, 33, 33, 47, 99))
            service = r.choice(SERVICES)
            put(case(r.choice(hosts) if kind in (1, 28) else service if kind == 12 else r.choice(names)))
            out.extend(struct.pack("!HHI", kind, 0x8001, r.choice((0, 1, 20, 120, 120, 120, 4500, 1 << 31))))
            size_at = len(out)
            out.extend(b"\0\0")
            if kind == 1:
                out.extend(r.randbytes(r.choice((4, 4, 4, 3))))
            elif kind == 28:
                out.extend(ipaddress.IPv6Address(r.choice(("fe80::1", "fe80::2", "fe80::3"))).packed)
            elif kind == 12:
                put(case(r.choice([n for n in names if n.endswith(service)])))
            elif kind == 33:
                out.extend(struct.pack("!HHH", 0, 0, r.choice((0, 8770, 7000))))
                put(case(r.choice(hosts)))
            elif kind == 47:
                put("mac.local.")
                out.extend(b"\0\x04\x40\0\0\x08")
            else:
                for t in r.sample((b"flags=1019", b"flags=0x3fb", b"flags=x", b"Name=B\xc3\xbcro", b"a", b"", b"\xff=1", b"k=v=w"), 3):
                    out.extend(bytes([len(t)]) + t)
            struct.pack_into("!H", out, size_at, len(out) - size_at - 2)
        struct.pack_into("!HHHHHH", out, 0, 0, 0x8400 if nr else 0, nq, nr, 0, 0)
        return bytes(out)

    @staticmethod
    def labels(name):
        raw, at, out = mdns.encode_dns_name(name), 0, []
        while raw[at]:
            out.append(raw[at + 1:at + 1 + raw[at]])
            at += 1 + raw[at]
        return out

    @staticmethod
    def python_parse(data):
        p = mdns.parse_mdns_packet(data)
        if p is None:
            return None
        lists = lambda d: {k: list(v) if isinstance(v, tuple) else [list(x) for x in v] for k, v in d.items()}
        return {"response": p.is_response, "ptrs": lists(p.ptrs), "srvs": lists(p.srvs), "txts": lists(p.txts),
                "aaaas": lists(p.aaaas), "as": lists(p.as_records), "spelling": p.spelling,
                "questions": [list(q) for q in p.questions]}

    def rust_parse(self, data):
        p = self.probe("dns_parse", data=data.hex())
        if p is not None:
            p["questions"] = [q[:2] for q in p["questions"]]
        return p

    def test_packets(self):
        for _ in range(300 * ROUNDS):
            data = self.packet()
            want = self.python_parse(data)
            self.assertIsNotNone(want)
            self.assertEqual(self.rust_parse(data), want)

    def test_damaged_packets(self):
        """Rust refuses names that point forward or are too long, and does not look into NSEC. What both read is the same."""
        r, read = self.rnd, 0
        for _ in range(600 * ROUNDS):
            data = bytearray(self.packet())
            for _ in range(r.randrange(1, 4)):
                data[r.randrange(len(data))] = r.randrange(256)
            data = bytes(data[:r.randrange(len(data))] if r.random() < .2 else data)
            a, b = self.python_parse(data), self.rust_parse(data)
            if a is not None and b is not None:
                self.assertEqual(self.v6(b), self.v6(a), data.hex())
                read += 1
        self.assertGreater(read, 100 * ROUNDS)
        for data in (b"", b"\0" * 11, b"\0\0\x84\0\0\1\0\0\0\0\0\0\xc0\x0c", b"\0\0\x84\0\0\1\0\0\0\0\0\0\1a\xc0\x0c\0\1\0\1"):
            self.assertIsNone(self.rust_parse(data))
            self.assertIsNone(self.python_parse(data))

    @staticmethod
    def v6(p):
        """glibc writes ::1.2.3.4 where others write ::102:304"""
        p["aaaas"] = {k: [str(ipaddress.IPv6Address(ip)), ttl] for k, (ip, ttl) in p["aaaas"].items()}
        return p

    def test_a_room_full_of_devices(self):
        """The same packets at the same times: the same answers, questions, devices and goodbyes."""
        r = self.rnd
        for _ in range(12 * ROUNDS):
            share, quic, extra = r.random() < .7, r.random() < .5, r.random() < .5
            now, sent, told = [1000.0], [], []
            m = mdns.LinkLocalMdns("lo", host_label="aurora", ipv6="fe80::9", port=8770, instance_id="c0ffee" if share else None,
                                   quic_instance="11-22" if quic else None, quic_port=8771 if quic else 0,
                                   browse_services=(mdns.AIRPLAY_SERVICE, mdns.HANDOFF_SERVICE),
                                   on_peer=lambda p: told.append(("peers", p)), on_peer_gone=lambda i: told.append(("gone", i)),
                                   on_service=lambda s: told.append(("services", s)), on_source=lambda ip: told.append(("source", ip)))
            m._send = lambda data, addr: sent.append([data.hex(), None if addr[0] == mdns.MDNS_IPV6_GROUP else [addr[0], addr[1]]])
            ours = []
            if share:
                ours.append({"type": mdns.SHARE_SERVICE, "instance": "c0ffee", "host": "aurora.local.", "ipv6": "fe80::9",
                             "port": 8770, "txt": {"flags": str(0x3FB)}, **({"quic": ["11-22", 8771]} if quic else {})})
            if extra:
                m.register_service(mdns.AIRPLAY_SERVICE, "Büro 1.2", 7000, {"a": "b"})
                ours.append({"type": mdns.AIRPLAY_SERVICE, "instance": "Büro 1\\.2", "host": "aurora.local.",
                             "ipv6": "fe80::9", "port": 7000, "txt": {"a": "b"}})
            events, want, at = [], [], 0

            def result():
                got = {k: [] for k in ("gone", "peers", "services")} | {"source": None, "send": list(sent)}
                for kind, v in told:
                    if kind == "source":
                        got[kind] = v
                    elif kind == "gone":
                        got[kind].append(v)
                    elif kind == "peers":
                        got[kind].append([v.instance_id, v.service_name, v.host_name, v.ipv6, v.port, v.flags, v.ifname])
                    else:
                        got[kind].append([v.service_type, v.instance, v.full_name, v.host_name, v.port, v.ipv6 or None,
                                          v.ipv4 or None, v.txt, v.ifname])
                sent.clear(), told.clear()
                return self.sorted(got)

            with mock.patch.object(mdns.time, "monotonic", lambda: now[0]):
                for _ in range(60):
                    at += r.choice((0, 10, 100, 249, 251, 1000, 7000, 30000))
                    now[0] = 1000 + at / 1000
                    if m._announces() and now[0] - m._last_announce >= m.reannounce_interval:
                        m.announce()
                    m._next_sweep = 0
                    m._sweep()
                    ticked = result()
                    data, src = self.packet(), r.choice(("fe80::1", "fe80::2", "fe80::3", "fe80::4", "2001:db8::1"))
                    m._handle_packet(data, (src, 5353, 0, 1))
                    events.append({"at": at, "data": data.hex(), "from": f"[{src}]:5353"})
                    want.append([ticked, result()])
            got = self.probe("mdns", browse=[mdns.AIRPLAY_SERVICE, mdns.HANDOFF_SERVICE], ours=ours, events=events)
            for i, (a, b) in enumerate(zip(got, want, strict=True)):
                self.assertEqual([self.sorted(x) for x in a], b, (i, events[i]))

    @staticmethod
    def sorted(d):
        return {k: sorted(v, key=repr) if k in ("gone", "peers", "services") else v for k, v in d.items()}

    # ------------------------------------------------------------ Bluetooth

    @staticmethod
    def decoded(frame):
        d = ble.decode_continuity_frame(frame)
        if isinstance(d, ble.WakePayload):
            return ["wake", d.version, [h.hex() for h in d.hashes], d.trailer]
        if isinstance(d, ble.AirPlayTargetBeacon):
            return ["target", d.flags, d.config_seed, d.ipv4]
        if isinstance(d, ble.HandoffFrame):
            return ["handoff", d.clipboard_ready, d.sequence, d.auth_tag, d.encrypted_payload.hex()]
        if isinstance(d, ble.NearbyInfoFrame):
            return ["nearby", d.activity_level, d.status_flags, d.data_flags, d.auth_tag.hex()]
        return None

    def advertisement(self):
        """Something as it is in the air: a few parts, some of them Apple's with known and unknown frames."""
        r, out = self.rnd, b""
        for _ in range(r.randrange(4)):
            if r.random() < .3:
                kind, body = r.choice((1, 9, 0x16, 0xFF)), r.randbytes(r.randrange(12))
            else:
                kind, body = 0xFF, b"\x4c\0"
                for _ in range(r.randrange(1, 4)):
                    tlv = r.choice((ble.WAKE_TLV_TYPE, ble.AIRPLAY_TARGET_TLV_TYPE, ble.AIRPLAY_SOURCE_TLV_TYPE,
                                    ble.HANDOFF_TLV_TYPE, ble.NEARBY_INFO_TLV_TYPE, r.randrange(256)))
                    data = r.randbytes(ble.WAKE_TLV_LEN if tlv == ble.WAKE_TLV_TYPE and r.random() < .8 else r.randrange(16))
                    body += bytes([tlv, len(data)]) + data
            out += bytes([len(body) + 1, kind]) + body
        return out

    def damaged(self, data):
        r, data = self.rnd, bytearray(data)
        for _ in range(r.randrange(3)):
            if data:
                data[r.randrange(len(data))] = r.randrange(256)
        return bytes(data[:r.randrange(len(data) + 1)] if r.random() < .3 else data)

    def test_bluetooth_frames(self):
        r = self.rnd
        for _ in range(400 * ROUNDS):
            data = self.damaged(self.advertisement())
            self.both(lambda: [[f.kind, f.payload.hex(), self.decoded(f)] for f in ble.parse_ad_continuity_frames(data)],
                      "ble", data=data.hex())
            ids = [self.text() for _ in range(r.randrange(6))]
            self.both(lambda: ble.build_wake_payload(ids).to_ad_bytes().hex(), "wake", identifiers=ids)
            text = r.choice(("", " ", "\t", "\x1c", "\u3000")) + self.text() + r.choice(("", "\n", "\x1f", "ΑΣ"))
            self.both(lambda: ble.short_contact_hash(text).hex(), "contact_hash", text=text)
            flags, seed, ip = r.randrange(256), r.randrange(256), str(ipaddress.IPv4Address(r.randrange(1 << 32)))
            self.both(lambda: ble.AirPlayTargetBeacon(flags, seed, ip).to_ad_bytes().hex(), "target", flags=flags, seed=seed, ipv4=ip)

    def test_what_the_kernel_hears(self):
        """The packets of the kernel's monitor (Python reads what btmon prints, so here they are made)."""
        r = self.rnd
        for _ in range(200 * ROUNDS):
            heard, extended = [self.advertisement() for _ in range(r.randrange(1, 4))], r.random() < .5
            reports = b""
            for data in heard:
                data = data[:200]
                if extended:  # type, address, two PHYs, set, power, strength, interval, address
                    reports += r.randbytes(2 + 1 + 6 + 2 + 1 + 1 + 1 + 2 + 7) + bytes([len(data)]) + data
                else:
                    reports += r.randbytes(1 + 1 + 6) + bytes([len(data)]) + data + r.randbytes(1)
            event = bytes([0x3E, (len(reports) + 2) & 255, 0x0D if extended else 0x02, len(heard)]) + reports
            packet = struct.pack("<HHH", 3, r.choice((0, 1)), len(event)) + event
            self.assertEqual(self.probe("heard", packet=packet.hex()), [d[:200].hex() for d in heard])
            for opcode in (2, 4, 5):
                self.assertEqual(self.probe("heard", packet=(struct.pack("<H", opcode) + packet[2:]).hex()), [])
            self.probe("heard", packet=self.damaged(packet).hex())  # says something, and lives


if __name__ == "__main__":
    unittest.main()
