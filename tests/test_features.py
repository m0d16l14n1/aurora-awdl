# SPDX-License-Identifier: GPL-2.0-only
"""Tests for streaming large transfers, simultaneous multi-peer, QUIC, AirPlay, Handoff, and Display."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
from pathlib import Path
import struct
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from aurora_awdl.airplay import (
    AirPlayClient,
    LocalMediaServer,
    target_from_record,
)
from aurora_awdl.archive import (
    StreamingArchiveExtractor,
    iter_share_archive_frames,
    total_paths_size,
)
from aurora_awdl.awdl import lookup_learned_mac, remember_peer_mac
from aurora_awdl.ble import (
    AIRPLAY_TARGET_TLV_TYPE,
    HANDOFF_TLV_TYPE,
    NEARBY_INFO_TLV_TYPE,
    AirPlayTargetBeacon,
    ContinuityFrame,
    HandoffFrame,
    NearbyInfoFrame,
    decode_continuity_frame,
    parse_ad_continuity_frames,
    parse_continuity_frames,
)
from aurora_awdl.cli import build_parser
from aurora_awdl.continuity import (
    build_webloc_bytes,
    extract_handoff_items,
    parse_webloc_bytes,
    push_url_over_awdl,
    summarize_continuity_frame,
)
from aurora_awdl.http_proto import ShareClient, ShareServer, generate_self_signed_cert
from aurora_awdl.mdns import (
    AIRPLAY_SERVICE,
    COMPANION_SERVICE,
    DISPLAY_SERVICE,
    HANDOFF_SERVICE,
    build_generic_service_announcement,
    extract_service_records,
    parse_mdns_packet,
)
from aurora_awdl.quic import ShareQuicServer, make_quic_client, quic_available
from aurora_awdl.sidecar import DisplayServer
from aurora_awdl.trust import TrustStore


class StreamingAndMultiPeerTests(unittest.TestCase):
    def test_streaming_dvzip_tiny_chunks_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "blob.bin"
            # Mix compressible + incompressible data across multiple 128 KiB frames.
            data = (b"A" * 180_000) + os.urandom(200_000) + (b"B" * 90_000)
            src.write_bytes(data)
            wire = b"".join(iter_share_archive_frames([src]))
            out_dir = root / "out"
            ext = StreamingArchiveExtractor(out_dir)
            # Feed tiny irregular chunks including 1-byte boundaries.
            pos = 0
            step = 1
            while pos < len(wire):
                ext.feed(wire[pos : pos + step])
                pos += step
                step = (step * 7) % 131 + 1
            files = ext.finish()
            self.assertEqual(len(files), 1)
            self.assertEqual(files[0].read_bytes(), data)
            self.assertEqual(total_paths_size([src]), len(data))

    def test_large_file_streaming_https_with_progress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "large.bin"
            payload = os.urandom(4 * 1024 * 1024)
            src.write_bytes(payload)
            want_sha = hashlib.sha256(payload).hexdigest()

            starts: list[str] = []
            prog_bytes: list[int] = []
            ends: list[tuple[str, bool]] = []
            recv_dir = root / "recv"

            server = ShareServer(
                bind_ipv6="::1", port=0, ifindex=0, receive_dir=recv_dir,
                computer_name="Receiver", model_name="MacBookAir",
                ask_callback=lambda _o: True, cert_dir=root / "tls",
                on_upload_start=lambda uid, _r, _tot, _c, _ask: starts.append(uid),
                on_upload_progress=lambda _uid, _r, done, _tot: prog_bytes.append(done),
                on_upload_end=lambda uid, _r, ok, _e: ends.append((uid, ok)),
            )
            server.start()
            try:
                client = ShareClient(ipv6="::1", port=server.actual_port, sender_name="Sender")
                sent_prog: list[int] = []
                try:
                    client.send_files([src], progress=lambda d, _t: sent_prog.append(d))
                finally:
                    client.close()
            finally:
                server.stop()

            self.assertEqual(len(starts), 1)
            self.assertEqual(ends, [(starts[0], True)])
            self.assertTrue(any(p > 0 for p in prog_bytes))
            self.assertTrue(any(p > 0 for p in sent_prog))
            got = (recv_dir / "large.bin").read_bytes()
            self.assertEqual(hashlib.sha256(got).hexdigest(), want_sha)

    def test_simultaneous_multi_peer_https_same_filename(self) -> None:
        """4 concurrent senders upload identically-named files simultaneously without clobbering."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            recv_dir = root / "recv"
            upload_ids: list[str] = []
            lock = threading.Lock()

            server = ShareServer(
                bind_ipv6="::1", port=0, ifindex=0, receive_dir=recv_dir,
                computer_name="Receiver", model_name="MacBookAir",
                ask_callback=lambda _o: True, cert_dir=root / "tls",
                on_upload_start=lambda uid, _r, _t, _c, _ask: (lock.acquire(), upload_ids.append(uid), lock.release()),
            )
            server.start()
            expected_hashes: set[str] = set()
            errors: list[Exception] = []

            def _worker(idx: int) -> None:
                try:
                    sub = root / f"peer{idx}"
                    sub.mkdir()
                    f = sub / "photo.bin"
                    blob = os.urandom(512 * 1024)
                    f.write_bytes(blob)
                    with lock:
                        expected_hashes.add(hashlib.sha256(blob).hexdigest())
                    client = ShareClient(ipv6="::1", port=server.actual_port, sender_name=f"Peer-{idx}")
                    try:
                        client.send_files([f])
                    finally:
                        client.close()
                except Exception as exc:
                    errors.append(exc)

            try:
                threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=20.0)
            finally:
                server.stop()

            self.assertEqual(errors, [])
            self.assertEqual(len(set(upload_ids)), 4)
            received = list(recv_dir.glob("photo*.bin"))
            self.assertEqual(len(received), 4)
            got_hashes = {hashlib.sha256(p.read_bytes()).hexdigest() for p in received}
            self.assertEqual(got_hashes, expected_hashes)

    def test_simultaneous_multi_peer_http3(self) -> None:
        if not quic_available():
            self.skipTest("aioquic not installed")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            recv_dir = root / "recv"
            cert, key = generate_self_signed_cert(root / "tls", "R")
            ctx = SimpleNamespace(
                computer_name="R", model_name="MacBookAir", receive_dir=recv_dir,
                ask_callback=lambda _o: True, on_received=None, keep_failed_dir=None,
            )
            server = ShareQuicServer("::1", "lo", 0, cert, key, ctx)
            server.start()
            expected: set[str] = set()
            errors: list[Exception] = []
            lock = threading.Lock()

            def _worker(idx: int) -> None:
                try:
                    sub = root / f"qpeer{idx}"
                    sub.mkdir()
                    f = sub / "clip.bin"
                    blob = os.urandom(400 * 1024)
                    f.write_bytes(blob)
                    with lock:
                        expected.add(hashlib.sha256(blob).hexdigest())
                    qcls = make_quic_client(ShareClient, "lo")
                    client = qcls(ipv6="::1", port=server.actual_port, sender_name=f"QPeer-{idx}")
                    try:
                        client.send_files([f])
                    finally:
                        client.close()
                except Exception as exc:
                    errors.append(exc)

            try:
                threads = [threading.Thread(target=_worker, args=(i,)) for i in range(3)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=20.0)
            finally:
                server.stop()

            self.assertEqual(errors, [])
            received = list(recv_dir.glob("clip*.bin"))
            self.assertEqual(len(received), 3)
            self.assertEqual({hashlib.sha256(p.read_bytes()).hexdigest() for p in received}, expected)


class BleContinuityTests(unittest.TestCase):
    def test_airplay_target_beacon_roundtrip(self) -> None:
        beacon = AirPlayTargetBeacon(flags=0x04, config_seed=0x2A, ipv4="192.168.1.42")
        ad = beacon.to_ad_bytes()
        frames = parse_ad_continuity_frames(ad)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].tlv_type, AIRPLAY_TARGET_TLV_TYPE)
        decoded = decode_continuity_frame(frames[0])
        self.assertEqual(decoded, beacon)

    def test_handoff_and_nearby_decoding(self) -> None:
        ho_body = bytes([0x08]) + struct.pack("<H", 0x1234) + bytes([0xAB]) + bytes(range(10))
        nb_body = bytes([0x35, 0x04, 0xDE, 0xAD])
        mfg = bytes([HANDOFF_TLV_TYPE, len(ho_body)]) + ho_body + bytes([NEARBY_INFO_TLV_TYPE, len(nb_body)]) + nb_body
        frames = parse_continuity_frames(mfg)
        self.assertEqual(len(frames), 2)
        ho = decode_continuity_frame(frames[0])
        self.assertIsInstance(ho, HandoffFrame)
        assert isinstance(ho, HandoffFrame)
        self.assertTrue(ho.clipboard_ready)
        self.assertEqual(ho.sequence, 0x1234)
        self.assertEqual(ho.auth_tag, 0xAB)
        ev = summarize_continuity_frame(frames[0])
        self.assertTrue(ev.clipboard_ready)
        self.assertIn("clipboard-staged", ev.summary)

        nb = decode_continuity_frame(frames[1])
        self.assertIsInstance(nb, NearbyInfoFrame)
        assert isinstance(nb, NearbyInfoFrame)
        self.assertEqual(nb.activity_level, 0x5)
        self.assertEqual(nb.status_flags, 0x3)
        self.assertEqual(nb.data_flags, 0x04)


class GenericMdnsTests(unittest.TestCase):
    def test_generic_service_roundtrip_v6_and_v4(self) -> None:
        for svc in (AIRPLAY_SERVICE, COMPANION_SERVICE, HANDOFF_SERVICE, DISPLAY_SERVICE):
            pkt = build_generic_service_announcement(
                service_type=svc,
                instance_name="Aurora-J815",
                host_label="aurora-j815",
                ipv6="fe80::1234:56ff:fe78:9abc",
                ipv4="192.168.1.50",
                port=7000,
                txt={"model": "MacBookAir", "v": "1"},
            )
            parsed = parse_mdns_packet(pkt)
            self.assertIsNotNone(parsed)
            assert parsed is not None
            recs = extract_service_records(parsed, svc, ifname="awdl0")
            self.assertEqual(len(recs), 1)
            rec = recs[0]
            self.assertEqual(rec.port, 7000)
            self.assertEqual(rec.ipv6, "fe80::1234:56ff:fe78:9abc")
            self.assertEqual(rec.ipv4, "192.168.1.50")
            self.assertEqual(rec.txt["model"], "MacBookAir")
            if svc == AIRPLAY_SERVICE:
                target = target_from_record(rec)
                self.assertEqual(target.model, "MacBookAir")


class AirPlayHandoffDisplayTests(unittest.TestCase):
    def test_local_media_server_range_requests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            media = Path(tmp) / "clip.mp4"
            media.write_bytes(b"0123456789abcdef")
            srv = LocalMediaServer(media, "127.0.0.1")
            srv.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                path = "/" + srv.url.split("/", 3)[3]
                conn.request("GET", path, headers={"Range": "bytes=4-9"})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 206)
                self.assertEqual(resp.read(), b"456789")
                conn.close()
            finally:
                srv.stop()

    def test_webloc_and_url_handoff_loopback(self) -> None:
        url = "https://aurora-silicon.org/docs"
        raw = build_webloc_bytes(url)
        self.assertEqual(parse_webloc_bytes(raw), url)
        items = extract_handoff_items([{"URL": url}, {"String": "hello"}])
        self.assertEqual(items, [("url", url), ("text", "hello")])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            recv_dir = root / "recv"
            server = ShareServer(
                bind_ipv6="::1", port=0, ifindex=0, receive_dir=recv_dir,
                computer_name="Phone", model_name="iPhone",
                ask_callback=lambda _o: True, cert_dir=root / "tls",
            )
            server.start()
            try:
                client = ShareClient(ipv6="::1", port=server.actual_port, sender_name="Linux")
                try:
                    push_url_over_awdl(client, url, title="Aurora Docs")
                finally:
                    client.close()
            finally:
                server.stop()
            weblocs = list(recv_dir.glob("*.webloc"))
            self.assertEqual(len(weblocs), 1)
            self.assertEqual(parse_webloc_bytes(weblocs[0].read_bytes()), url)

    def test_display_server_mjpeg_and_input_backchannel(self) -> None:
        got_inputs: list[dict] = []
        srv = DisplayServer(
            ifname="awdl0-nonexistent",
            name="TestDisplay",
            port=0,
            source="test",
            width=320,
            height=200,
            fps=10,
            enable_input=False,
            require_auth=True,
            on_input=got_inputs.append,
        )
        urls = srv.start()
        try:
            self.assertTrue(len(urls) >= 1)
            conn = http.client.HTTPConnection("127.0.0.1", srv.actual_port, timeout=5)
            # Unauthorized client must be rejected with 403.
            conn.request("GET", "/")
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 403)

            # Redeem one-time pairing token to get session cookie.
            conn.request("GET", f"/pair/{srv.pair_token}")
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 302)
            cookie = r.getheader("Set-Cookie", "").split(";", 1)[0]
            self.assertTrue(cookie.startswith("aurora_disp="))

            # Second unauthenticated redeem of the same token must be rejected.
            conn.request("GET", f"/pair/{srv.pair_token}")
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 403)

            hdr = {"Cookie": cookie}
            conn.request("GET", "/", headers=hdr)
            r = conn.getresponse()
            self.assertEqual(r.status, 200)
            html = r.read().decode("utf-8")
            self.assertIn("/stream.mjpg", html)

            conn.request("GET", "/info", headers=hdr)
            r = conn.getresponse()
            self.assertEqual(r.status, 200)
            info = json.loads(r.read().decode("utf-8"))
            self.assertEqual(info["name"], "TestDisplay")
            self.assertTrue(info["paired"])

            conn.request(
                "POST", "/input",
                body=json.dumps({"type": "down", "x": 0.5, "y": 0.25, "pressure": 0.8}).encode(),
                headers={"Content-Type": "application/json", "Cookie": cookie},
            )
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 204)
            self.assertEqual(len(got_inputs), 1)
            self.assertAlmostEqual(got_inputs[0]["x"], 0.5)

            conn.request("GET", "/stream.mjpg", headers=hdr)
            r = conn.getresponse()
            self.assertEqual(r.status, 200)
            chunk = r.read(4096)
            self.assertIn(b"--auroraframe", chunk)
            self.assertIn(b"\xff\xd8", chunk)
            conn.close()
        finally:
            srv.stop()

    def test_trust_store_and_non_eui64_neighbor_lookup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trusted.json"
            store = TrustStore(path)
            dev = store.trust("iPhone-nikita", model="iPhone", sender_id="abc123", auto_accept=True)
            store.set_contacts(["user@example.com", "+15551234567", "USER@EXAMPLE.COM"])
            # Reload from disk and verify persistence.
            store2 = TrustStore(path)
            self.assertEqual(len(store2.devices()), 1)
            self.assertEqual(store2.contacts(), ["user@example.com", "+15551234567"])
            matched = store2.match(sender_id="ABC123", name="Renamed Phone")
            self.assertIsNotNone(matched)
            assert matched is not None
            self.assertTrue(matched.auto_accept)
            self.assertTrue(store2.untrust(dev.id))
            self.assertIsNone(store2.match(sender_id="abc123"))

        remember_peer_mac("fe80::1234:5678:9abc:def0", "02:00:5E:10:00:42")
        self.assertEqual(lookup_learned_mac("fe80::1234:5678:9abc:def0%awdl0"), "02:00:5e:10:00:42")

    def test_cli_subcommands_parse(self) -> None:
        p = build_parser()
        self.assertEqual(p.parse_args(["airplay", "discover"]).airplay_cmd, "discover")
        self.assertEqual(p.parse_args(["airplay", "receive"]).airplay_cmd, "receive")
        self.assertEqual(p.parse_args(["handoff", "scan"]).handoff_cmd, "scan")
        self.assertEqual(p.parse_args(["handoff", "daemon"]).handoff_cmd, "daemon")
        self.assertEqual(p.parse_args(["display", "discover"]).display_cmd, "discover")
        self.assertEqual(p.parse_args(["display", "serve", "--source", "test"]).source, "test")
        self.assertEqual(p.parse_args(["send", "a.txt"]).transport, "auto")
        self.assertTrue(p.parse_args(["receive", "--no-quic"]).no_quic)


if __name__ == "__main__":
    unittest.main()
