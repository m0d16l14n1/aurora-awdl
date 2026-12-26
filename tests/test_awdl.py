# SPDX-License-Identifier: GPL-2.0-only
"""Unit and end-to-end loopback integration tests for aurora-awdl."""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock
import zlib

from aurora_awdl.archive import (
    _write_odc_entry,
    decode_upload_body,
    extract_share_archive,
    frame_zlib,
    pack_share_archive,
    upload_archive_complete,
    uti_for_path,
)
from aurora_awdl.cli import BackgroundOnce, _discover_matches, _pick_by_model, boot_instance_id, build_parser, host_label_for
from aurora_awdl.awdl import (
    bring_interface_down,
    _find_peer_ctl,
    add_awdl_peer,
    build_share_service_tlvs,
    clear_awdl_service_tlvs,
    quiet_start,
    decode_awdl_dns_name,
    ensure_peer_neighbor,
    ipv6_eui64_to_mac,
    mac_to_eui64_link_local,
    parse_awdl_services,
    read_awdl_service_peers,
    read_awdl_status,
    remove_awdl_peer,
    set_awdl_arpa,
    set_awdl_service_tlvs,
)
from aurora_awdl.ble import (
    MANUFACTURER_ID,
    BlueZWakeListener,
    _parse_btmon_line,
    build_wake_payload,
    parse_ad_structures,
    parse_manufacturer_data,
    short_contact_hash,
)
from aurora_awdl.http_proto import (
    ShareClient,
    ShareServer,
    IncomingOffer,
    _ScopedHTTPSConnection,
)
from aurora_awdl.mdns import (
    SHARE_SERVICE,
    DEFAULT_SHARE_FLAGS,
    TYPE_AAAA,
    TYPE_SRV,
    TYPE_TXT,
    LinkLocalMdns,
    build_ptr_query,
    build_record_query,
    build_service_announcement,
    extract_share_peers,
    parse_mdns_packet,
)


class TestBleWake(unittest.TestCase):
    def test_roundtrip_everyone_payload(self) -> None:
        payload = build_wake_payload()
        ad = payload.to_ad_bytes()
        self.assertEqual(ad[1], 0xFF)
        self.assertEqual(int.from_bytes(ad[2:4], "little"), MANUFACTURER_ID)
        decoded = parse_ad_structures(ad)
        self.assertEqual(decoded, payload)

    def test_roundtrip_contact_hashes(self) -> None:
        payload = build_wake_payload(["Alice@Example.com", "+15551234567"])
        self.assertEqual(payload.hashes[0], short_contact_hash("alice@example.com"))
        self.assertEqual(payload.hashes[1], short_contact_hash("+15551234567"))
        self.assertEqual(payload.hashes[2], b"\x00\x00")
        decoded = parse_manufacturer_data(payload.to_tlv_bytes())
        self.assertEqual(decoded, payload)

    def test_invalid_truncated_returns_none(self) -> None:
        self.assertIsNone(parse_manufacturer_data(b"\x05\x12\x00\x01"))
        self.assertIsNone(parse_ad_structures(b"\x20\xff\x4c\x00"))

    def test_btmon_line_parsing(self) -> None:
        payload = build_wake_payload(["bob@example.com"])
        ad_hex = payload.to_ad_bytes().hex(" ")
        tlv_hex = payload.to_tlv_bytes().hex(" ")
        self.assertEqual(_parse_btmon_line(f"        Data[24]: {ad_hex}\n"), payload)
        self.assertEqual(_parse_btmon_line(f"        Data: {tlv_hex}\n"), payload)
        self.assertIsNone(_parse_btmon_line("        Company: Example (76)\n"))
        self.assertIsNone(_parse_btmon_line("        Data: 02 01 1a\n"))

    def test_btmon_multiline_apple_tlv(self) -> None:
        """btmon splits a decoded Apple TLV over a header and hex-dump lines."""
        payload = build_wake_payload(["bob@example.com"])
        body = payload.to_tlv_bytes()[2:]
        dump = [
            "> HCI Event: LE Meta Event (0x3e) plen 43\n",
            "      LE Advertising Report (0x02)\n",
            "        Company: Apple, Inc. (76)\n",
            "          Type: AirDrop (5)\n",
            f"          Data[{len(body)}]:\n",
            "            " + body[:16].hex(" ") + "\n",
            "            " + body[16:].hex(" ") + "\n",
            "        RSSI: -48 dBm (0xd0)\n",
            "> HCI Event: LE Meta Event (0x3e) plen 20\n",
            "        Company: Apple, Inc. (76)\n",
            "          Type: Nearby Info (16)\n",
            "          Data[2]:\n",
            "            01 02\n",
        ]
        seen = []
        listener = BlueZWakeListener(on_wake=seen.append, debounce_sec=0.0)
        listener._proc = SimpleNamespace(stdout=iter(dump))
        listener._loop()
        self.assertEqual(seen, [payload])


class TestAwdlAddress(unittest.TestCase):
    def test_peer_neighbor_permanent_without_register(self) -> None:
        ok = SimpleNamespace(returncode=0, stderr="")
        with mock.patch("aurora_awdl.awdl.subprocess.run", return_value=ok) as run, \
                mock.patch("aurora_awdl.awdl.add_awdl_peer") as add:
            mac = ensure_peer_neighbor("awdl0", "fe80::200:5eff:fe00:3%awdl0", register=False)
        self.assertEqual(mac, "00:00:5e:00:00:03")
        add.assert_not_called()
        args = run.call_args.args[0]
        self.assertEqual(args[:5], ["ip", "-6", "neigh", "replace", "fe80::200:5eff:fe00:3"])
        self.assertEqual(args[-2:], ["nud", "permanent"])
        with mock.patch("aurora_awdl.awdl.subprocess.run", return_value=ok), \
                mock.patch("aurora_awdl.awdl.add_awdl_peer") as add:
            ensure_peer_neighbor("awdl0", "fe80::200:5eff:fe00:3")
        add.assert_called_once()

    def test_bring_interface_down(self) -> None:
        ok = SimpleNamespace(returncode=0, stderr="")
        with mock.patch("aurora_awdl.awdl.subprocess.run", return_value=ok) as run:
            self.assertTrue(bring_interface_down("awdl0"))
        self.assertEqual(run.call_args.args[0], ["ip", "link", "set", "dev", "awdl0", "down"])
        bad = SimpleNamespace(returncode=2, stderr="Operation not permitted")
        with mock.patch("aurora_awdl.awdl.subprocess.run", return_value=bad):
            self.assertFalse(bring_interface_down("awdl0"))

    def test_mac_to_eui64(self) -> None:
        self.assertEqual(
            mac_to_eui64_link_local("02:11:22:33:44:55"),
            "fe80::11:22ff:fe33:4455",
        )
        self.assertEqual(
            mac_to_eui64_link_local("a4:83:e7:01:02:03"),
            "fe80::a683:e7ff:fe01:203",
        )
        self.assertEqual(
            ipv6_eui64_to_mac("fe80::11:22ff:fe33:4455"),
            "02:11:22:33:44:55",
        )
        self.assertEqual(
            ipv6_eui64_to_mac("fe80::a683:e7ff:fe01:203%awdl0"),
            "a4:83:e7:01:02:03",
        )
        self.assertIsNone(ipv6_eui64_to_mac("::1"))
        self.assertIsNone(ipv6_eui64_to_mac("2001:db8::1"))

    def test_find_peer_ctl_direct_and_per_pci(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertIsNone(_find_peer_ctl(root))

            pci_dir = root / "0000:01:00.0"
            pci_dir.mkdir()
            pci_ctl = pci_dir / "awdl_peers"
            pci_ctl.write_text("", encoding="utf-8")
            arpa_ctl = pci_dir / "awdl_arpa"
            arpa_ctl.write_text("", encoding="utf-8")
            status_ctl = pci_dir / "awdl_status"
            status_ctl.write_text("interface=awdl0 active=1\n", encoding="utf-8")

            self.assertEqual(_find_peer_ctl(root), pci_ctl)
            self.assertTrue(add_awdl_peer("02:11:22:33:44:55", debugfs_root=root))
            self.assertEqual(pci_ctl.read_text(encoding="utf-8"), "add 02:11:22:33:44:55\n")
            self.assertTrue(remove_awdl_peer("02:11:22:33:44:55", debugfs_root=root))
            self.assertEqual(pci_ctl.read_text(encoding="utf-8"), "del 02:11:22:33:44:55\n")
            self.assertTrue(set_awdl_arpa("My MacBook.local", debugfs_root=root))
            self.assertEqual(arpa_ctl.read_text(encoding="utf-8"), "My-MacBook\n")
            self.assertEqual(read_awdl_status(debugfs_root=root), "interface=awdl0 active=1")

            direct = root / "awdl_peers"
            direct.write_text("", encoding="utf-8")
            self.assertEqual(_find_peer_ctl(root), direct)

    def test_awdl_service_response_tlvs_roundtrip(self) -> None:
        tlvs = build_share_service_tlvs(
            instance_id="a1b2c3d4e5f6",
            host_label="aurora-j815",
            port=8770,
            flags=DEFAULT_SHARE_FLAGS,
        )
        self.assertLessEqual(len(tlvs), 220)
        # Decode raw 0x02 TLVs into simulated kernel awdl_services debugfs lines.
        lines: list[str] = []
        pos = 0
        while pos < len(tlvs):
            tlv_type = tlvs[pos]
            tlv_len = int.from_bytes(tlvs[pos + 1 : pos + 3], "little")
            body = tlvs[pos + 3 : pos + 3 + tlv_len]
            pos += 3 + tlv_len
            self.assertEqual(tlv_type, 0x02)
            nlen = int.from_bytes(body[0:2], "little")
            name_raw = body[2 : 2 + nlen]
            dns_type = body[2 + nlen]
            rdlen = int.from_bytes(body[4 + nlen : 6 + nlen], "little")
            rdata_raw = body[6 + nlen : 6 + nlen + rdlen]
            lines.append(
                f"mac=02:11:22:33:44:55 chan=6 arpa=aurora-j815 type={dns_type} "
                f"name={name_raw.hex()} rdata={rdata_raw.hex()} age_ms=42"
            )
        self.assertEqual(len(lines), 3)
        self.assertEqual(decode_awdl_dns_name(b"\x08_airdrop\xc0\x15"), "_airdrop._tcp.local.")

        peers = parse_awdl_services("\n".join(lines), ifname="awdl0")
        self.assertEqual(len(peers), 1)
        peer = peers[0]
        self.assertEqual(peer.instance_id, "a1b2c3d4e5f6")
        self.assertEqual(peer.host_name, "aurora-j815.local.")
        self.assertEqual(peer.ipv6, "fe80::11:22ff:fe33:4455")
        self.assertEqual(peer.port, 8770)
        self.assertEqual(peer.flags, DEFAULT_SHARE_FLAGS)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pci_dir = root / "0000:01:00.0"
            pci_dir.mkdir()
            svc_ctl = pci_dir / "awdl_service_tlvs"
            svc_ctl.write_bytes(b"")
            svc_out = pci_dir / "awdl_services"
            svc_out.write_text("\n".join(lines) + "\n", encoding="utf-8")

            self.assertTrue(set_awdl_service_tlvs(tlvs, debugfs_root=root))
            self.assertEqual(svc_ctl.read_bytes(), tlvs)
            disk_peers = read_awdl_service_peers(ifname="awdl0", debugfs_root=root)
            self.assertEqual(len(disk_peers), 1)
            self.assertEqual(disk_peers[0].instance_id, "a1b2c3d4e5f6")
            # the driver clears on a zero-length write(); a buffered
            # write_bytes(b"") would not issue one
            writes: list[bytes] = []
            real_write = os.write

            def record(fd: int, data: bytes) -> int:
                writes.append(bytes(data))
                return real_write(fd, data)

            with mock.patch("aurora_awdl.awdl.os.write", side_effect=record):
                self.assertTrue(clear_awdl_service_tlvs(debugfs_root=root))
            self.assertEqual(writes, [b""])


class TestMdns(unittest.TestCase):
    def test_announcement_roundtrip(self) -> None:
        pkt = build_service_announcement(
            instance_id="a1b2c3d4e5f6",
            host_label="aurora-j815",
            ipv6="fe80::11:22ff:fe33:4455",
            port=8770,
            flags=DEFAULT_SHARE_FLAGS,
        )
        parsed = parse_mdns_packet(pkt)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertTrue(parsed.is_response)
        peers = extract_share_peers(parsed, ifname="awdl0")
        self.assertEqual(len(peers), 1)
        peer = peers[0]
        self.assertEqual(peer.instance_id, "a1b2c3d4e5f6")
        self.assertEqual(peer.ipv6, "fe80::11:22ff:fe33:4455")
        self.assertEqual(peer.port, 8770)
        self.assertEqual(peer.flags, DEFAULT_SHARE_FLAGS)

    def test_announcement_nsec(self) -> None:
        pkt = build_service_announcement(
            instance_id="a1b2c3d4e5f6", host_label="alarm", ipv6="fe80::11:22ff:fe33:4455", port=8770,
        )
        self.assertEqual(int.from_bytes(pkt[10:12], "big"), 2)  # two additional records
        parsed = parse_mdns_packet(pkt)
        assert parsed is not None
        self.assertEqual(parsed.nsecs["alarm.local."], {TYPE_AAAA})
        self.assertEqual(parsed.nsecs["a1b2c3d4e5f6._airdrop._tcp.local."], {TYPE_TXT, TYPE_SRV})
        # the records the peers use are still all there
        self.assertEqual(len(extract_share_peers(parsed, ifname="awdl0")), 1)

    def test_source_hook_once_per_address(self) -> None:
        seen: list[str] = []
        with mock.patch("aurora_awdl.mdns.socket.if_nametoindex", return_value=13):
            m = LinkLocalMdns("awdl0", on_source=seen.append)
        m._note_source(("fe80::200:5eff:fe00:3%awdl0", 5353, 0, 13))
        m._note_source(("fe80::200:5eff:fe00:3%awdl0", 5353, 0, 13))
        m._note_source(("fe80::200:5eff:fe00:2", 5353, 0, 13))
        m._note_source(("2001:db8::1", 5353, 0, 13))
        self.assertEqual(seen, ["fe80::200:5eff:fe00:3", "fe80::200:5eff:fe00:2"])

    def test_ptr_query_and_qu_flag(self) -> None:
        q = build_ptr_query(SHARE_SERVICE)
        parsed = parse_mdns_packet(q)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertFalse(parsed.is_response)
        self.assertEqual(parsed.questions, [(SHARE_SERVICE, 12)])
        self.assertEqual(parsed.unicast_questions, [])

        qu = build_ptr_query(SHARE_SERVICE, unicast_response=True)
        parsed_qu = parse_mdns_packet(qu)
        self.assertIsNotNone(parsed_qu)
        assert parsed_qu is not None
        self.assertEqual(parsed_qu.unicast_questions, [(SHARE_SERVICE, 12)])

        srv_q = build_record_query("abc._airdrop._tcp.local.", TYPE_SRV)
        parsed_srv = parse_mdns_packet(srv_q)
        assert parsed_srv is not None
        self.assertEqual(parsed_srv.questions, [("abc._airdrop._tcp.local.", TYPE_SRV)])

        aaaa_q = build_record_query("phone.local.", TYPE_AAAA)
        parsed_aaaa = parse_mdns_packet(aaaa_q)
        assert parsed_aaaa is not None
        self.assertEqual(parsed_aaaa.questions, [("phone.local.", TYPE_AAAA)])

    def test_split_packet_record_assembly(self) -> None:
        # Simulate iOS sending SRV/TXT in one packet and AAAA in a later packet.
        full = build_service_announcement(
            instance_id="deadbeef1234",
            host_label="iphone-test",
            ipv6="fe80::12:34ff:fe56:789a",
            port=8771,
            flags=0x03FB,
        )
        parsed = parse_mdns_packet(full)
        assert parsed is not None
        svc = "deadbeef1234._airdrop._tcp.local."
        peers = extract_share_peers(
            parse_mdns_packet(build_ptr_query(SHARE_SERVICE)),  # type: ignore[arg-type]
            ifname="awdl0",
            known_hosts={"iphone-test.local.": "fe80::12:34ff:fe56:789a"},
            known_srvs={svc: ("iphone-test.local.", 8771)},
            known_txts={svc: {"flags": "1019"}},
        )
        self.assertEqual(len(peers), 1)
        self.assertEqual(peers[0].instance_id, "deadbeef1234")
        self.assertEqual(peers[0].port, 8771)
        self.assertEqual(peers[0].flags, 0x03FB)


class TestArchive(unittest.TestCase):
    def test_pack_and_extract_files_and_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_file = root / "hello.txt"
            src_file.write_text("aurora awdl payload\n", encoding="utf-8")
            src_dir = root / "photos"
            src_dir.mkdir()
            (src_dir / "shot.jpg").write_bytes(b"\xff\xd8\xff\xe0test")

            self.assertEqual(uti_for_path(src_file), "public.plain-text")
            self.assertEqual(uti_for_path(src_dir), "public.folder")
            self.assertEqual(uti_for_path(src_dir / "shot.jpg"), "public.jpeg")

            blob = pack_share_archive([src_file, src_dir])
            dest = root / "out"
            extracted = extract_share_archive(blob, dest)
            self.assertEqual(len(extracted), 2)
            self.assertEqual((dest / "hello.txt").read_text(encoding="utf-8"), "aurora awdl payload\n")
            self.assertEqual((dest / "photos" / "shot.jpg").read_bytes(), b"\xff\xd8\xff\xe0test")

            # Second extraction into same directory preserves original via unique suffix.
            extracted2 = extract_share_archive(blob, dest)
            self.assertEqual(len(extracted2), 2)
            self.assertTrue((dest / "hello-1.txt").exists())

    def test_a_link_is_left_out_and_the_rest_arrives(self) -> None:
        raw = io.BytesIO()
        for ino, (name, mode, data) in enumerate([
                ("./App", stat.S_IFDIR | 0o755, b""), ("./App/Current", stat.S_IFLNK | 0o777, b"/etc"),
                ("./App/Current/passwd", stat.S_IFREG | 0o644, b"text"),
                ("./App/AC\\DC.txt", stat.S_IFREG | 0o644, b"loud")]):
            _write_odc_entry(raw, name, ino, mode, 0, data)
        _write_odc_entry(raw, "TRAILER!!!", 0, 0, 0, b"")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertLogs("aurora_awdl.archive", "WARNING"):
                out = extract_share_archive(raw.getvalue(), Path(tmp))
            self.assertEqual([str(p.relative_to(tmp)) for p in out], ["App/Current/passwd", "App/AC\\DC.txt"])
            self.assertFalse((Path(tmp) / "App" / "Current").is_symlink())
            self.assertEqual(out[0].read_bytes(), b"text")

    def test_files_and_folders_keep_their_date(self) -> None:
        then, now = 1_500_000_000, time.time()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Trip" / "Day 1").mkdir(parents=True)
            (root / "Trip" / "Day 1" / "a.jpg").write_bytes(b"x" * 300_000)
            (root / "Trip" / "empty").touch()
            (root / "future").write_text("clock is wrong")
            for n, p in enumerate([root / "Trip" / "Day 1" / "a.jpg", root / "Trip" / "Day 1",
                                   root / "Trip" / "empty", root / "Trip"]):
                os.utime(p, (then + n, then + n))
            os.utime(root / "future", (now + 1e6, now + 1e6))
            extract_share_archive(pack_share_archive([root / "Trip", root / "future"]), root / "out")
            for name in ("Trip/Day 1/a.jpg", "Trip/Day 1", "Trip/empty", "Trip"):
                self.assertEqual((root / "out" / name).stat().st_mtime, (root / name).stat().st_mtime, name)
            self.assertLess(abs((root / "out" / "future").stat().st_mtime - now), 60)

    def test_reject_path_traversal_and_devices(self) -> None:
        for bad_name, mode in [
            ("../escape.txt", stat.S_IFREG | 0o644),
            ("/etc/passwd", stat.S_IFREG | 0o644),
            ("./pipe", stat.S_IFIFO | 0o644),
            ("./disk", stat.S_IFBLK | 0o644),
        ]:
            buf = io.BytesIO()
            with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
                _write_odc_entry(gz, bad_name, 1, mode, 0, b"bad")
                _write_odc_entry(gz, "TRAILER!!!", 0, 0, 0, b"")
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    extract_share_archive(buf.getvalue(), Path(tmp))


    def test_framed_zlib_upload(self) -> None:
        # The iPhone's upload of 2026-11-27: 4-byte big-endian lengths, each followed by zlib data.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "IMG_0001.HEIC").write_bytes(bytes(range(256)) * 300)
            cpio = gzip.decompress(pack_share_archive([root / "IMG_0001.HEIC"]))
            frames = [zlib.compress(p) for p in (cpio[:90], cpio[90:40000], cpio[40000:])]
            body = b"".join(len(f).to_bytes(4, "big") + f for f in frames)
            self.assertEqual(body[4:6], b"x\x9c")
            self.assertEqual(decode_upload_body(body), cpio)
            stream = zlib.compress(cpio)  # one stream cut into frames also decodes
            split = b"".join(len(c).to_bytes(4, "big") + c for c in (stream[:7], stream[7:]))
            self.assertEqual(decode_upload_body(split), cpio)
            out = extract_share_archive(body, root / "out")
            self.assertEqual([p.name for p in out], ["IMG_0001.HEIC"])
            self.assertEqual(out[0].read_bytes(), (root / "IMG_0001.HEIC").read_bytes())
            with self.assertRaises(ValueError):
                decode_upload_body(body[:-3])

    def test_dvzip_stored_frames_and_appledouble(self) -> None:
        # An iPhone's x-dvzip body: bit 31 of the frame word marks a stored
        # (uncompressed) frame, typically 64 KiB of JPEG between zlib frames; the archive carries
        # a "._" AppleDouble member after the file, which we do not keep.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            photo = bytes((i * 7919) & 0xFF for i in range(150000))
            raw = io.BytesIO()
            _write_odc_entry(raw, ".", 1, stat.S_IFDIR | 0o755, 0, b"")
            _write_odc_entry(raw, "./IMG_0002.JPG", 2, stat.S_IFREG | 0o644, 0, photo)
            _write_odc_entry(raw, "./._IMG_0002.JPG", 3, stat.S_IFREG | 0o644, 0, b"\0\x05\x16\x07")
            _write_odc_entry(raw, "TRAILER!!!", 0, 0, 0, b"")
            cpio = raw.getvalue()
            head, mid, tail = cpio[:300], cpio[300:300 + 0x10000], cpio[300 + 0x10000:]
            body = (len(zlib.compress(head)).to_bytes(4, "big") + zlib.compress(head)
                    + (0x80000000 | len(mid)).to_bytes(4, "big") + mid
                    + len(zlib.compress(tail)).to_bytes(4, "big") + zlib.compress(tail))
            self.assertEqual(decode_upload_body(body), cpio)
            out = extract_share_archive(body, root / "out")
            self.assertEqual([p.name for p in out], ["IMG_0002.JPG"])
            self.assertEqual(out[0].read_bytes(), photo)
            # our own framer stores what zlib cannot shrink, and decodes back
            noise = bytes(__import__("os").urandom(0x30000))
            framed = frame_zlib(noise)
            self.assertTrue(int.from_bytes(framed[:4], "big") & 0x80000000)
            self.assertEqual(decode_upload_body(framed), noise)

    def test_sender_wrapper_folder_unwrapped(self) -> None:
        # An iPhone's archive: each file inside its own
        # "./NSIRD_AirDrop_<id>/" folder. The files land in the destination itself.
        with tempfile.TemporaryDirectory() as tmp:
            raw = io.BytesIO()
            _write_odc_entry(raw, ".", 1, stat.S_IFDIR | 0o755, 0, b"")
            _write_odc_entry(raw, "./NSIRD_AirDrop_Ab12Cd", 2, stat.S_IFDIR | 0o755, 0, b"")
            _write_odc_entry(raw, "./NSIRD_AirDrop_Ab12Cd/IMG_0003.JPG", 3, stat.S_IFREG | 0o644, 0, b"jpg")
            _write_odc_entry(raw, "./NSIRD_AirDrop_Xy34Zw", 4, stat.S_IFDIR | 0o755, 0, b"")
            _write_odc_entry(raw, "./NSIRD_AirDrop_Xy34Zw/IMG_0003.JPG", 5, stat.S_IFREG | 0o644, 0, b"two")
            _write_odc_entry(raw, "./album", 6, stat.S_IFDIR | 0o755, 0, b"")
            _write_odc_entry(raw, "./album/a.png", 7, stat.S_IFREG | 0o644, 0, b"png")
            _write_odc_entry(raw, "TRAILER!!!", 0, 0, 0, b"")
            dest = Path(tmp).resolve() / "out"
            out = extract_share_archive(zlib.compress(raw.getvalue()), dest)
            self.assertEqual(sorted(p.relative_to(dest).as_posix() for p in out),
                             ["IMG_0003-1.JPG", "IMG_0003.JPG", "album/a.png"])
            self.assertEqual(sorted(p.name for p in dest.iterdir()),
                             ["IMG_0003-1.JPG", "IMG_0003.JPG", "album"])

    def test_newc_cpio(self) -> None:
        def member(name: bytes, data: bytes, mode: int) -> bytes:
            fields = (1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0)
            hdr = b"070701" + b"".join(b"%08X" % v for v in fields)
            return (hdr + name + b"\0" * ((4 - (110 + len(name)) % 4) % 4)
                    + data + b"\0" * ((4 - len(data) % 4) % 4))

        blob = member(b"./a.txt\0", b"hello", 0o100644) + member(b"TRAILER!!!\0", b"", 0)
        with tempfile.TemporaryDirectory() as tmp:
            out = extract_share_archive(zlib.compress(blob), Path(tmp))
            self.assertEqual([p.read_bytes() for p in out], [b"hello"])

    def test_boot_instance_id_is_stable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            boot = Path(tmp) / "boot_id"
            boot.write_text("0f3c2a1e-0000-4000-8000-000000000001\n")
            a = boot_instance_id("alarm", str(boot))
            self.assertEqual(a, boot_instance_id("alarm", str(boot)))
            self.assertEqual(len(a), 12)
            int(a, 16)
            boot.write_text("0f3c2a1e-0000-4000-8000-000000000002\n")
            self.assertNotEqual(a, boot_instance_id("alarm", str(boot)))


class TestPeerChoice(unittest.TestCase):
    def test_discover_reply_without_model(self) -> None:
        # An iPhone's /Discover reply: computer name and IsAirDropable only.
        seen: list = []
        self.assertTrue(_discover_matches({"ReceiverComputerName": "Test iPhone", "IsAirDropable": True},
                                          "iphone", seen))
        self.assertFalse(_discover_matches({"ReceiverComputerName": "Test iPhone", "IsAirDropable": False},
                                           "iphone", seen))
        self.assertTrue(_discover_matches({"ReceiverModelName": "Mac15,13", "ReceiverComputerName": "desk"},
                                          "mac15", seen))
        self.assertFalse(_discover_matches({}, "iphone", seen))
        self.assertEqual(seen, ["Test iPhone (no model)", "Test iPhone (no model, not taking files)",
                                "desk (Mac15,13)", "? (no model)"])


class TestHttpsTransferLoopback(unittest.TestCase):
    def test_discover_ask_upload_and_decline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            recv_dir = root / "recv"
            src = root / "sample.txt"
            src.write_text("transferred over ipv6 tls", encoding="utf-8")

            offers: list[IncomingOffer] = []
            seen_addrs: list[str] = []
            accept_flag = True

            def ask_cb(offer: IncomingOffer) -> bool:
                offers.append(offer)
                return accept_flag

            server = ShareServer(
                bind_ipv6="::1",
                port=0,
                ifindex=0,
                receive_dir=recv_dir,
                computer_name="Aurora-Receiver",
                model_name="MacBookAir15",
                ask_callback=ask_cb,
                on_peer_addr=seen_addrs.append,
                cert_dir=root / "tls",
            )
            server.start()
            try:
                client = ShareClient(
                    ipv6="::1",
                    port=server.actual_port,
                    ifindex=0,
                    sender_name="Aurora-Sender",
                )
                info = client.send_files([src])
                self.assertEqual(info["ReceiverComputerName"], "Aurora-Receiver")
                self.assertEqual(len(offers), 1)
                self.assertEqual(offers[0].sender_name, "Aurora-Sender")
                self.assertIn("::1", seen_addrs)
                self.assertEqual(
                    (recv_dir / "sample.txt").read_text(encoding="utf-8"),
                    "transferred over ipv6 tls",
                )

                # The iPhone's framed zlib upload is unpacked too (as sample-1.txt).
                client.send_files([src], "framed")
                self.assertEqual(
                    (recv_dir / "sample-1.txt").read_text(encoding="utf-8"),
                    "transferred over ipv6 tls",
                )

                # Verify chunked Transfer-Encoding with trailer headers on a keep-alive connection.
                archive = pack_share_archive([src])
                chunked_body = (
                    f"{len(archive):x}\r\n".encode("ascii")
                    + archive
                    + b"\r\n0\r\nX-Trailer: ok\r\n\r\n"
                )
                conn = _ScopedHTTPSConnection(
                    "::1",
                    server.actual_port,
                    ifindex=0,
                    timeout=10.0,
                    context=client._ssl_ctx,
                )
                server.uploads.grant("::1")  # what an accepted /Ask does
                try:
                    conn.request(
                        "POST",
                        "/Upload",
                        body=chunked_body,
                        headers={
                            "Content-Type": "application/x-cpio",
                            "Transfer-Encoding": "chunked",
                            "Connection": "keep-alive",
                        },
                    )
                    resp1 = conn.getresponse()
                    resp1.read()
                    self.assertEqual(resp1.status, 200)
                    # Follow-up request on the exact same TCP/TLS connection must stay in sync.
                    conn.request(
                        "POST",
                        "/Discover",
                        body=b"",
                        headers={"Content-Length": "0", "Connection": "close"},
                    )
                    resp2 = conn.getresponse()
                    resp2.read()
                    self.assertEqual(resp2.status, 200)
                finally:
                    conn.close()
                self.assertTrue((recv_dir / "sample-1.txt").exists())

                accept_flag = False
                with self.assertRaises(PermissionError):
                    client.send_files([src])
            finally:
                server.stop()


class PickByModelTests(unittest.TestCase):
    """The sender keeps looking: a phone found after another peer is still tried (run 20261128-070514)."""

    @staticmethod
    def _peer(iid, flags, ip):
        from aurora_awdl.mdns import SharePeer
        return SharePeer(instance_id=iid, service_name=iid, host_name=iid + ".local.", ipv6=ip,
                           port=8770, flags=flags)

    def test_late_peer_and_flags_first(self):
        silent = self._peer("silent", 0, "fe80::1")
        phone = self._peer("phone", 0x1b3fb, "fe80::2")
        rounds = [[silent], [silent, phone]]
        tried = []

        def refresh():
            return rounds.pop(0) if len(rounds) > 1 else rounds[0]

        class Client:
            def __init__(self, ipv6, **_kw):
                self.ip = ipv6

            def discover(self):
                tried.append(self.ip)
                if self.ip == "fe80::1":
                    raise TimeoutError("timed out")
                return {"ReceiverComputerName": "iPhone", "IsAirDropable": True}

            def close(self):
                pass

        info = SimpleNamespace(name="awdl0", ifindex=13)
        with mock.patch("aurora_awdl.cli.ShareClient", Client), \
                mock.patch("aurora_awdl.cli.ensure_peer_neighbor"), \
                mock.patch("aurora_awdl.cli.time.sleep"):
            got = _pick_by_model(info, [silent], "iPhone", "alarm", "MacBookAir", window=5.0,
                                 refresh=refresh)
        self.assertIs(got, phone)
        # round 1 only knew the silent peer; in round 2 the flagged phone goes before it
        self.assertEqual(tried, ["fe80::1", "fe80::2"])




class HostLabelTests(unittest.TestCase):
    def test_default_explicit_and_random(self) -> None:
        self.assertEqual(host_label_for(None, "my laptop"), "my-laptop")
        self.assertEqual(host_label_for("box", "my laptop"), "box")
        a, b = host_label_for("random", "x"), host_label_for("random", "x")
        self.assertNotEqual(a, b)
        self.assertEqual(len(a), 36)
        self.assertLessEqual(len(build_share_service_tlvs("0123456789ab", a, 8770)), 220)

    def test_options_parse(self) -> None:
        p = build_parser()
        self.assertEqual(p.parse_args(["receive", "--host-label", "random"]).host_label, "random")
        self.assertIsNone(p.parse_args(["send", "f"]).host_label)
        self.assertTrue(p.parse_args(["receive", "--no-service-tlvs"]).no_service_tlvs)
        self.assertFalse(p.parse_args(["receive"]).no_service_tlvs)


class LinkPeerTests(unittest.TestCase):
    def test_parse_awdl_link_peers(self) -> None:
        from aurora_awdl.awdl import parse_awdl_link_peers
        text = ("02:00:5e:00:00:01 ring=27 sub=5860 comp=5860\n"
                "seq 02:00:5e:00:00:02 age_ms=102 differs 149/128\n"
                "seq 02:00:5e:00:00:04 age_ms=77345 differs 149/128\n"
                "seq 02:00:5e:00:00:01 age_ms=12 differs 149/128\n"
                "6,6,6,6,149,149\n")
        self.assertEqual(parse_awdl_link_peers(text), ["02:00:5e:00:00:01", "02:00:5e:00:00:02"])



class QuietStartTests(unittest.TestCase):
    def test_skipped_when_up_or_zero(self) -> None:
        with mock.patch("aurora_awdl.awdl.interface_admin_up", return_value=True), \
                mock.patch("aurora_awdl.awdl.subprocess.run") as run, \
                mock.patch("aurora_awdl.awdl.time.sleep") as sleep:
            self.assertFalse(quiet_start("awdl0", 20))
            self.assertFalse(quiet_start("awdl0", 0))
            run.assert_not_called()
            sleep.assert_not_called()

    def test_quiet_then_ipv6_on(self) -> None:
        order: list[str] = []
        with mock.patch("aurora_awdl.awdl.interface_admin_up", return_value=False), \
                mock.patch("aurora_awdl.awdl.clear_awdl_service_tlvs",
                           side_effect=lambda **_: order.append("clear")), \
                mock.patch("aurora_awdl.awdl.set_awdl_arpa",
                           side_effect=lambda name, **_: order.append("arpa " + name)), \
                mock.patch("aurora_awdl.awdl._set_ipv6_disabled",
                           side_effect=lambda _i, d: order.append("v6 off" if d else "v6 on")), \
                mock.patch("aurora_awdl.awdl.subprocess.run",
                           side_effect=lambda *a, **k: order.append("up")), \
                mock.patch("aurora_awdl.awdl.time.sleep",
                           side_effect=lambda s: order.append(f"sleep {s:g}")):
            self.assertTrue(quiet_start("awdl0", 20))
        self.assertEqual(order, ["clear", "arpa aurora", "v6 off", "up", "sleep 20", "v6 on"])


def _tls_client(port: int):
    import socket as _s
    import ssl as _ssl
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = _ssl.CERT_NONE
    raw = _s.create_connection(("::1", port), timeout=10)
    return ctx.wrap_socket(raw)


def _read_response(sock) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        part = sock.recv(4096)
        if not part:
            break
        data += part
    head, _, rest = data.partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        if k.strip().lower() == b"content-length":
            length = int(v)
    while len(rest) < length:
        rest += sock.recv(4096)
    return head


class UploadStallTests(unittest.TestCase):
    """A sender that sends the whole archive and holds back the end chunk (J815 run 143609)."""

    def _server(self, root: Path) -> ShareServer:
        server = ShareServer(bind_ipv6="::1", port=0, ifindex=0, receive_dir=root / "recv",
                               computer_name="R", cert_dir=root / "tls")
        server.start()
        server.uploads.grant("::1")  # what an accepted /Ask does
        return server

    def _upload_head(self, body_len_hint: int = 0) -> bytes:
        return (b"POST /Upload HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-dvzip\r\n"
                b"Transfer-Encoding: chunked\r\nTotalBytes: 12\r\nConnection: keep-alive\r\n\r\n")

    def _chunks(self, body: bytes) -> bytes:
        out = b""
        for i in range(0, len(body), 1000):
            part = body[i:i + 1000]
            out += f"{len(part):x}\r\n".encode() + part + b"\r\n"
        return out

    def test_archive_complete_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "a.txt"
            src.write_bytes(os.urandom(3000))
            body = frame_zlib(gzip.decompress(pack_share_archive([src])))
            self.assertTrue(upload_archive_complete(body))
            self.assertFalse(upload_archive_complete(body[:len(body) // 2]))
            self.assertFalse(upload_archive_complete(body[:-3]))
            self.assertFalse(upload_archive_complete(b""))

    def test_whole_archive_without_end_chunk_is_answered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "photo.bin"
            src.write_bytes(os.urandom(20000))
            body = frame_zlib(gzip.decompress(pack_share_archive([src])))
            server = self._server(root)
            try:
                sock = _tls_client(server.actual_port)
                sock.sendall(self._upload_head() + self._chunks(body))
                sock.settimeout(8)
                head = _read_response(sock)
                self.assertIn(b"200", head.split(b"\r\n")[0])
                self.assertEqual((root / "recv" / "photo.bin").read_bytes(), src.read_bytes())
                # the end chunk comes late: the connection is still good for the next request
                sock.sendall(b"0\r\n\r\n")
                sock.sendall(b"POST /Discover HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
                head = _read_response(sock)
                self.assertIn(b"200", head.split(b"\r\n")[0])
                sock.close()
            finally:
                server.stop()

    def test_partial_archive_waits_for_more(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "photo.bin"
            src.write_bytes(os.urandom(20000))
            body = frame_zlib(gzip.decompress(pack_share_archive([src])))
            server = self._server(root)
            try:
                sock = _tls_client(server.actual_port)
                sock.sendall(self._upload_head() + self._chunks(body[:5000]))
                sock.settimeout(3.5)
                with self.assertRaises(OSError):  # no answer: the archive is not whole
                    sock.recv(100)
                sock.settimeout(8)
                sock.sendall(self._chunks(body[5000:]) + b"0\r\n\r\n")
                head = _read_response(sock)
                self.assertIn(b"200", head.split(b"\r\n")[0])
                self.assertEqual((root / "recv" / "photo.bin").read_bytes(), src.read_bytes())
                sock.close()
            finally:
                server.stop()

    def test_pipelined_request_after_a_body(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            server = self._server(root)
            try:
                sock = _tls_client(server.actual_port)
                one = b"POST /Discover HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc"
                sock.sendall(one + one)
                sock.settimeout(8)
                self.assertIn(b"200", _read_response(sock).split(b"\r\n")[0])
                self.assertIn(b"200", _read_response(sock).split(b"\r\n")[0])
                sock.close()
            finally:
                server.stop()

    def test_stalled_handshake_does_not_block_others(self) -> None:
        import socket as _s
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            server = self._server(root)
            try:
                idle = _s.create_connection(("::1", server.actual_port), timeout=10)  # no TLS hello
                sock = _tls_client(server.actual_port)
                sock.settimeout(5)
                sock.sendall(b"POST /Discover HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
                self.assertIn(b"200", _read_response(sock).split(b"\r\n")[0])
                sock.close()
                idle.close()
            finally:
                server.stop()


class BackgroundOnceTests(unittest.TestCase):
    def test_once_per_key_in_the_interval(self) -> None:
        import threading as _t
        seen: list[str] = []
        done = _t.Event()

        def fn(key: str) -> None:
            seen.append(key)
            if len(seen) == 2:
                done.set()

        hook = BackgroundOnce(fn, min_interval=60.0)
        try:
            self.assertTrue(hook.submit("a"))
            self.assertFalse(hook.submit("a"))
            self.assertTrue(hook.submit("b"))
            self.assertTrue(done.wait(5))
        finally:
            hook.stop()
        self.assertEqual(seen, ["a", "b"])


class QuicAdvertTests(unittest.TestCase):
    def test_announcement_with_asquic(self) -> None:
        pkt = build_service_announcement(instance_id="a1b2c3d4e5f6", host_label="aurora-j815",
                                         ipv6="fe80::11:22ff:fe33:4455", port=8770,
                                         quic_instance="5C5CF453-1B7F-4246-B4B6-8CACD2996360",
                                         quic_port=63475)
        parsed = parse_mdns_packet(pkt)
        assert parsed is not None
        self.assertEqual(len(extract_share_peers(parsed, ifname="awdl0")), 1)
        q = "5c5cf453-1b7f-4246-b4b6-8cacd2996360._asquic._udp.local."
        srvs = {k.lower(): v for k, v in parsed.srvs.items()}
        self.assertIn(q, srvs)
        self.assertEqual(srvs[q][0].rstrip(".").lower(), "aurora-j815.local")
        self.assertEqual(srvs[q][1], 63475)

    def test_tlvs_with_asquic_fit(self) -> None:
        plain = build_share_service_tlvs(instance_id="a1b2c3d4e5f6", host_label="alarm", port=8770)
        with_q = build_share_service_tlvs(instance_id="a1b2c3d4e5f6", host_label="alarm", port=8770,
                                            quic_instance="5C5CF453-1B7F-4246-B4B6-8CACD2996360")
        self.assertLessEqual(len(with_q), 220)
        self.assertTrue(with_q.startswith(plain))
        self.assertIn(b"_asquic", with_q)


class SessionWatchTests(unittest.TestCase):
    def _watch(self, status, slept, now):
        from aurora_awdl.awdl import SessionWatch
        calls = []
        w = SessionWatch(lambda: calls.append("clear"), lambda: calls.append("publish"), quiet=20.0,
                         read_status=lambda: status[0], slept=lambda: slept[0], now=lambda: now[0])
        return w, calls

    def test_counter(self) -> None:
        from aurora_awdl.awdl import awdl_status_counter
        self.assertEqual(awdl_status_counter("active=1 starts=3 svc_tlvs=135", "starts"), 3)
        self.assertIsNone(awdl_status_counter("active=1", "starts"))
        self.assertIsNone(awdl_status_counter(None, "starts"))

    def test_new_session_unpublishes_then_republishes(self) -> None:
        status, slept, now = ["starts=2"], [0.0], [100.0]
        w, calls = self._watch(status, slept, now)
        w.poll()
        self.assertEqual(calls, [])
        status[0] = "starts=3"  # the driver restarted the session (after a resume)
        w.poll()
        self.assertEqual(calls, ["clear"])
        now[0] = 110.0
        w.poll()
        self.assertEqual(calls, ["clear"])
        now[0] = 120.5
        w.poll()
        self.assertEqual(calls, ["clear", "publish"])
        w.poll()
        self.assertEqual(calls, ["clear", "publish"])

    def test_suspend_without_counter(self) -> None:
        status, slept, now = [None], [5.0], [0.0]
        w, calls = self._watch(status, slept, now)
        slept[0] = 194.5  # 189.5 s of suspend (run 143609)
        w.poll()
        self.assertEqual(calls, ["clear"])
        now[0] = 21.0
        w.poll()
        self.assertEqual(calls, ["clear", "publish"])

    def test_restart_during_the_pause_extends_it(self) -> None:
        status, slept, now = ["starts=1"], [0.0], [0.0]
        w, calls = self._watch(status, slept, now)
        status[0] = "starts=2"; w.poll()
        now[0] = 15.0; status[0] = "starts=3"; w.poll()
        now[0] = 25.0; w.poll()
        self.assertEqual(calls, ["clear"])
        now[0] = 35.5; w.poll()
        self.assertEqual(calls, ["clear", "publish"])


class QuicTransferLoopback(unittest.TestCase):
    def test_send_over_http3(self) -> None:
        from aurora_awdl.quic import ShareQuicServer, make_quic_client, quic_available
        if not quic_available():
            self.skipTest("aioquic not installed")
        from aurora_awdl.http_proto import ShareClient, generate_self_signed_cert
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "q.bin"
            src.write_bytes(os.urandom(50000))
            cert, key = generate_self_signed_cert(root / "tls", "R")
            offers = []
            ctx = SimpleNamespace(computer_name="R", model_name="MacBookAir", receive_dir=root / "recv",
                                  ask_callback=lambda o: offers.append(o) or True, on_received=None,
                                  keep_failed_dir=None)
            server = ShareQuicServer("::1", "lo", 0, cert, key, ctx, log_dir=root / "h3")
            server.start()
            try:
                cls = make_quic_client(ShareClient, "lo")
                client = cls(ipv6="::1", port=server.actual_port, sender_name="S")
                info = client.send_files([src])
                self.assertEqual(info["ReceiverComputerName"], "R")
                self.assertEqual(len(offers), 1)
                self.assertEqual((root / "recv" / "q.bin").read_bytes(), src.read_bytes())
                self.assertEqual(len(list((root / "h3").glob("*.json"))), 3)
            finally:
                server.stop()

    def test_unended_request_is_kept(self) -> None:
        from aurora_awdl.quic import ShareQuicServer, H3Session, quic_available
        if not quic_available():
            self.skipTest("aioquic not installed")
        from aurora_awdl.http_proto import generate_self_signed_cert
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert, key = generate_self_signed_cert(root / "tls", "R")
            ctx = SimpleNamespace(computer_name="R", model_name="MacBookAir", receive_dir=root / "recv",
                                  ask_callback=lambda o: True, on_received=None, keep_failed_dir=None)
            server = ShareQuicServer("::1", "lo", 0, cert, key, ctx, log_dir=root / "h3")
            server.start()
            ctx.uploads.grant("::1")  # what an accepted /Ask does
            try:
                sess = H3Session("::1", "lo", server.actual_port)
                c = sess._client
                sid = c._quic.get_next_available_stream_id()
                c._http.send_headers(sid, [(b":method", b"POST"), (b":scheme", b"https"),
                                           (b":authority", b"x"), (b":path", b"/Upload")])
                c._http.send_data(sid, b"part of a body", end_stream=False)
                c.transmit()
                time.sleep(0.3)
                sess.close()
                time.sleep(0.3)
            finally:
                server.stop()
            kept = [json.loads(p.read_text()) for p in (root / "h3").glob("*Upload.json")]
            self.assertEqual(len(kept), 1)
            self.assertFalse(kept[0]["stream_ended"])
            self.assertEqual(kept[0]["body_len"], 14)
            self.assertTrue((root / "h3" / "qlog").is_dir())

    @contextlib.contextmanager
    def _quic_server(self):
        from aurora_awdl.quic import ShareQuicServer, quic_available
        if not quic_available():
            self.skipTest("aioquic not installed")
        from aurora_awdl.http_proto import generate_self_signed_cert
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert, key = generate_self_signed_cert(root / "tls", "R")
            ctx = SimpleNamespace(computer_name="R", model_name="MacBookAir", receive_dir=root / "recv",
                                  ask_callback=lambda o: True, on_received=None, keep_failed_dir=None)
            server = ShareQuicServer("::1", "lo", 0, cert, key, ctx)
            server.start()
            try:
                yield server
            finally:
                server.stop()

    def test_one_peer_can_not_take_every_connection(self) -> None:
        from aurora_awdl import quic
        with mock.patch.object(quic, "QUIC_MAX_PER_PEER", 2), self._quic_server() as server:
            first, second = (quic.H3Session("::1", "lo", server.actual_port) for _ in range(2))
            try:
                with self.assertRaises((TimeoutError, OSError)):
                    quic.H3Session("::1", "lo", server.actual_port, connect_timeout=1.0)
                self.assertEqual(len(set(server._server._protocols.values())), 2)
                first.close()
                deadline = time.monotonic() + 10  # it is counted until the end of its closing time
                while len(set(server._server._protocols.values())) > 1 and time.monotonic() < deadline:
                    time.sleep(0.05)
                quic.H3Session("::1", "lo", server.actual_port).close()
            finally:
                first.close()
                second.close()

    def test_what_one_connection_keeps_in_memory(self) -> None:
        """Many half-sent requests together get no more than one large one does."""
        from aurora_awdl import quic
        with mock.patch.object(quic, "_META_BODY_LIMIT", 1000), self._quic_server() as server:
            sess = quic.H3Session("::1", "lo", server.actual_port)
            try:
                c = sess._client

                async def half(size: int) -> None:
                    sid = c._quic.get_next_available_stream_id()
                    c._waiters[sid] = asyncio.get_running_loop().create_future()
                    c._http.send_headers(sid, [(b":method", b"POST"), (b":scheme", b"https"),
                                               (b":authority", b"x"), (b":path", b"/Discover")])
                    c._http.send_data(sid, bytes(size), end_stream=False)
                    c.transmit()
                    return c._waiters[sid]

                waiting = [sess._call(half(600), 5.0) for _ in range(2)]
                deadline = time.monotonic() + 5
                while not waiting[1].done() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual([w.done() for w in waiting], [False, True])
                headers = dict(waiting[1].result()[0])
                self.assertEqual(headers.get(b":status", headers.get(":status")), b"413")
            finally:
                sess.close()


if __name__ == "__main__":
    unittest.main()
