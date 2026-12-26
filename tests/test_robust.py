# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for faults that only showed with real devices: peers that leave, phones that
retry, users who change their mind, senders that should not be let in. No radio, no root.

    python3 -m unittest tests.test_robust
"""

import errno
import gzip
import os
from pathlib import Path
import socket
import struct
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from aurora_awdl import archive, awdl, ble, engine as engine_mod, mdns as mdns_mod, outbox, trust
from aurora_awdl.continuity import build_webloc_bytes
from aurora_awdl.engine import Engine, MAX_OFFERS_PER_PEER, Transfer
from aurora_awdl.http_proto import LocalHTTPServer, ShareClient, ShareServer
from aurora_awdl.mdns import LinkLocalMdns, SharePeer, build_service_announcement
from aurora_awdl.upload import PART_PREFIX, IncomingUpload, UploadGrants


def wait_for(pred, what="it", timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        got = pred()
        if got:
            return got
        time.sleep(0.01)
    raise AssertionError(f"timeout waiting for {what}")


class MdnsTests(unittest.TestCase):
    PHONE = ("fe80::1%awdl0", 5353, 0, 3)
    MAC = ("fe80::2%awdl0", 5353, 0, 3)

    def setUp(self):
        self.now = 1000.0
        self.seen, self.gone = [], []
        patch = mock.patch.object(mdns_mod.time, "monotonic", lambda: self.now)
        patch.start()
        self.addCleanup(patch.stop)
        self.mdns = LinkLocalMdns(ifname="lo", on_peer=lambda p: self.seen.append(p.instance_id),
                                  on_peer_gone=self.gone.append)

    @staticmethod
    def packet(who, ip, ttl=120):
        return build_service_announcement(instance_id=who, host_label=f"{who}-host", ipv6=ip, port=8770,
                                          flags=0x3FB, ttl=ttl)

    def test_a_peer_that_left_does_not_come_back(self):
        self.mdns._handle_packet(self.packet("aaaaaaaaaaaa", "fe80::1"), self.PHONE)
        self.assertEqual(self.seen, ["aaaaaaaaaaaa"])
        # another device talks: only that one was heard
        self.mdns._handle_packet(self.packet("bbbbbbbbbbbb", "fe80::2"), self.MAC)
        self.assertEqual(self.seen, ["aaaaaaaaaaaa", "bbbbbbbbbbbb"])
        self.now += 4600  # past any lifetime
        self.mdns._handle_packet(self.packet("bbbbbbbbbbbb", "fe80::2"), self.MAC)
        self.mdns._sweep()
        self.assertEqual([p.instance_id for p in self.mdns.peers()], ["bbbbbbbbbbbb"])

    def test_goodbye(self):
        self.mdns._handle_packet(self.packet("aaaaaaaaaaaa", "fe80::1"), self.PHONE)
        self.mdns._handle_packet(self.packet("aaaaaaaaaaaa", "fe80::1", ttl=0), self.PHONE)
        self.assertEqual(self.gone, ["aaaaaaaaaaaa"])
        self.assertEqual(self.mdns.peers(), [])

    def test_garbage_and_failing_hooks(self):
        self.mdns.on_peer = mock.Mock(side_effect=RuntimeError("a bug in the caller"))
        good = self.packet("aaaaaaaaaaaa", "fe80::1")
        for data in (b"", b"\x00" * 12, good[:40], b"\x00\x00\x84\x00" + b"\xff" * 60, os.urandom(300), good):
            try:
                self.mdns._handle_packet(data, self.PHONE)
            except RuntimeError:
                pass  # the loop's guard; see test_loop_survives
        self.assertEqual(len(self.mdns.peers()), 1)

    def test_cache_is_bounded(self):
        for i in range(mdns_mod.MAX_RECORDS + 50):
            self.mdns._handle_packet(self.packet(f"{i:012x}", f"fe80::{i + 1:x}"), self.PHONE)
        self.assertLessEqual(len(self.mdns.peers()), mdns_mod.MAX_RECORDS)


class PacketFilterTests(unittest.TestCase):
    """The classic BPF program, run in Python."""

    @staticmethod
    def run_filter(frame: bytes) -> bool:
        prog = [struct.unpack_from("@HBBI", awdl._bpf_program(), i) for i in
                range(0, len(awdl._bpf_program()), 8)]
        pc, acc = 0, 0
        while True:
            code, jt, jf, k = prog[pc]
            pc += 1
            if code == 0x30:
                if k >= len(frame):
                    return False
                acc = frame[k]
            elif code == 0x28:
                if k + 1 >= len(frame):
                    return False
                acc = int.from_bytes(frame[k:k + 2], "big")
            elif code == 0x15:
                pc += jt if acc == k else jf
            elif code == 0x45:
                pc += jt if acc & k else jf
            elif code == 0x06:
                return k > 0
            else:
                raise AssertionError(f"unknown instruction {code:#x}")

    @staticmethod
    def frame(proto: int, payload: bytes) -> bytes:
        return b"\x33" * 12 + b"\x86\xdd" + struct.pack("!IHBB", 6 << 28, len(payload), proto, 255) + bytes(32) + payload

    def test_what_passes(self):
        def tcp(flags):
            return self.frame(6, struct.pack("!HHIIBBHHH", 5000, 8770, 0, 0, 5 << 4, flags, 0, 0, 0))

        def udp(src):
            return self.frame(17, struct.pack("!HHHH", src, 5353, 8, 0))
        passes = {"neighbour solicitation": self.frame(58, bytes(24)), "hop-by-hop": self.frame(0, bytes(16)),
                  "SYN": tcp(0x02), "SYN+ACK": tcp(0x12), "mDNS": udp(5353)}
        drops = {"ACK": tcp(0x10), "data": tcp(0x18), "FIN": tcp(0x11), "QUIC": udp(44000), "cut short": tcp(0x02)[:60],
                 "other": self.frame(50, bytes(20))}
        for name, f in passes.items():
            self.assertTrue(self.run_filter(f), name)
        for name, f in drops.items():
            self.assertFalse(self.run_filter(f), name)


class StartTests(unittest.TestCase):
    def test_server_start_asks_no_dns(self):
        with mock.patch("socket.getfqdn", side_effect=AssertionError("a DNS lookup")):
            srv = LocalHTTPServer(("127.0.0.1", 0), None)
        srv.server_close()
        self.assertEqual(srv.server_name, "127.0.0.1")


class GrantTests(unittest.TestCase):
    def test_one_yes_is_one_upload(self):
        g = UploadGrants()
        self.assertIsNone(g.take("fe80::1"))
        g.grant("fe80::1%awdl0")
        self.assertIsNone(g.take("fe80::2"))
        first = g.take("FE80::1")
        self.assertIsNotNone(first)
        self.assertIsNone(g.take("fe80::1"))
        g.put_back("fe80::1", first)  # the upload broke off
        self.assertIsNotNone(g.take("fe80::1"))
        g.grant("fe80::1")
        g.revoke("fe80::1")
        self.assertIsNone(g.take("fe80::1"))

    def test_two_requests_of_one_sender(self):
        g = UploadGrants()
        for name in "abc":
            g.grant("fe80::1", id=name)
        first = g.take("fe80::1")
        self.assertEqual(first.id, "a")
        g.revoke("fe80::1", "b")  # the user took back the middle one
        g.put_back("fe80::1", first)  # and the first broke off: it is what comes again
        self.assertEqual([g.take("fe80::1").id, g.take("fe80::1").id, g.take("fe80::1")], ["a", "c", None])

    def test_a_long_upload_that_broke_off_may_be_repeated(self):
        g = UploadGrants()
        g.grant("fe80::1")
        first = g.take("fe80::1")
        with mock.patch("aurora_awdl.upload.time.monotonic", return_value=time.monotonic() + 2 * g.TTL):
            g.put_back("fe80::1", first)
            self.assertIsNotNone(g.take("fe80::1"))

    def test_size_limit(self):
        limit = archive.ask_size_limit
        self.assertEqual(limit([{"FileName": "a"}]), archive.DEFAULT_MAX_EXTRACT_BYTES)
        self.assertEqual(limit([{"FileSize": 5}, {"FileName": "a"}]), archive.DEFAULT_MAX_EXTRACT_BYTES)
        self.assertLess(limit([{"FileSize": 5}, {"FileSize": 10}]), 1 << 30)

    def test_runs_out(self):
        g = UploadGrants()
        g.grant("fe80::1")
        with mock.patch("aurora_awdl.upload.time.monotonic", return_value=time.monotonic() + g.TTL + 1):
            self.assertIsNone(g.take("fe80::1"))


class ServerTests(unittest.TestCase):
    """The HTTPS receiver on ::1."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.inbox = self.dir / "in"
        self.inbox.mkdir()
        self.answer = True
        self.ended = []
        self.srv = ShareServer(bind_ipv6="::1", port=0, ifindex=0, receive_dir=self.inbox, computer_name="Air", model_name="Mac",
                               ask_callback=lambda offer: self.answer, cert_dir=self.dir / "tls",
                               on_upload_end=lambda *a: self.ended.append(a))
        self.srv.start()
        self.addCleanup(self.srv.stop)

    def client(self, **kw):
        c = ShareClient(ipv6="::1", port=self.srv.actual_port, ifindex=0, sender_name="Phone", timeout=10.0, **kw)
        self.addCleanup(c.close)
        return c

    def file(self, name="a.txt", data=b"hello"):
        p = self.dir / name
        p.write_bytes(data)
        return p

    def test_upload_nobody_agreed_to(self):
        with self.assertRaises(Exception) as err:
            self.client().upload([self.file()])
        self.assertIn("401", str(err.exception))
        self.assertEqual(list(self.inbox.iterdir()), [])
        self.answer = False
        with self.assertRaises(Exception):
            self.client().send_files([self.file()])
        self.assertEqual(list(self.inbox.iterdir()), [])

    def test_broken_upload_leaves_nothing_and_may_be_repeated(self):
        c = self.client()
        c.discover()
        self.assertTrue(c.ask([self.file()]))
        with mock.patch.object(archive, "iter_cpio_odc_chunks", side_effect=OSError(errno.EIO, "the disk")):
            with self.assertRaises(Exception):
                c.upload([self.file("big.bin", os.urandom(1 << 20))])
        self.client().upload([self.file("b.txt", b"again")])
        wait_for(lambda: (self.inbox / "b.txt").is_file(), "the second try")
        self.assertEqual([p.name for p in self.inbox.iterdir()], ["b.txt"])

    def test_more_than_was_asked_for(self):
        c = self.client()
        c.discover()
        self.assertTrue(c.ask([self.file()]))
        for grants in self.srv.uploads._grants.values():
            grants[0].max_bytes = 1000
        with self.assertRaises(Exception):
            c.upload([self.file("small.txt"), self.file("big.bin", bytes(5000))])
        wait_for(lambda: self.ended, "the end")
        self.assertIn("maximum", self.ended[0][3])
        self.assertEqual(list(self.inbox.iterdir()), [])

    def test_a_partial_upload_is_out_of_sight(self):
        self.assertTrue(self.client().ask([self.file()]))
        up = IncomingUpload(self.srv, "::1", {}, cancel=lambda: None, grant=self.srv.uploads.take("::1"))
        whole = archive.pack_share_archive([self.file("a.txt", b"x" * 100000), self.file("b.txt")])
        up.feed(whole[:len(whole) // 2])
        self.assertEqual([p.name.startswith(PART_PREFIX) for p in self.inbox.iterdir()], [True])
        (self.inbox / "b.txt").write_text("already there")
        self.assertTrue(up.feed(whole[len(whole) // 2:]))
        self.assertEqual(sorted(p.name for p in up.files), ["a.txt", "b-1.txt"])
        self.assertEqual(sorted(p.name for p in self.inbox.iterdir()), ["a.txt", "b-1.txt", "b.txt"])

    def test_stop_ends_open_connections(self):
        c = self.client()
        c.discover()
        self.assertTrue(c.ask([self.file()]))  # this connection stays open for the upload
        raw = socket.create_connection(("::1", self.srv.actual_port))  # one that never says a word
        self.addCleanup(raw.close)
        httpd = self.srv._httpd
        wait_for(lambda: len(httpd._open) == 2, "both connections")
        t0 = time.monotonic()
        self.srv.stop()
        wait_for(lambda: not httpd._open and not httpd._conns, "them to end", 3)
        self.assertLess(time.monotonic() - t0, 3)
        with self.assertRaises(Exception):
            c.ask([self.file()])

    def test_abort_wakes_a_blocked_send(self):
        gate = threading.Event()
        self.addCleanup(gate.set)
        self.srv._httpd.ask_callback = lambda offer: gate.wait(20) and False
        c = self.client()
        failed = []

        def run():
            try:
                c.send_files([self.file()])
            except Exception as exc:
                failed.append(exc)
        t = threading.Thread(target=run)
        t.start()
        time.sleep(0.5)  # it now waits for the person at the other end
        t0 = time.monotonic()
        c.abort()
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertTrue(failed)


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_same_name_twice(self):
        for d in ("one", "two"):
            (self.dir / d).mkdir()
            (self.dir / d / "x.jpg").write_text(d)
        paths = [self.dir / "one" / "x.jpg", self.dir / "two" / "x.jpg"]
        self.assertEqual(archive.share_names(paths), ["x.jpg", "x 2.jpg"])

    def test_larger_than_the_format_allows(self):
        big = self.dir / "movie.mov"
        with open(big, "wb") as f:
            f.truncate(archive.CPIO_ODC_MAX_FILE + 1)
        with self.assertRaisesRegex(ValueError, "8 GiB"):
            archive.check_sendable([big])


class OutboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        (self.dir / "out").mkdir()

    def pass_over(self, paths, **kw):
        ours, theirs = outbox.socket_pair()
        box = outbox.Outbox(self.dir / "out")
        self.addCleanup(box.close)
        t = threading.Thread(target=lambda: self._offer(ours, paths))
        t.start()
        try:
            with theirs:
                box.fill(theirs, timeout=5)
        finally:
            t.join()
        return box

    @staticmethod
    def _offer(sock, paths):
        with sock:
            try:
                outbox.offer(sock, paths)
            except OSError:
                pass

    def test_copies_links_and_limits(self):
        src = self.dir / "Trip"
        src.mkdir()
        for i in range(6):
            (src / f"{i}.bin").write_bytes(os.urandom(100))
        want = {p.name: p.read_bytes() for p in src.iterdir()}
        for limit in (0, 3, 100):  # all copied, some of each, all held open
            with mock.patch.object(outbox.Outbox, "HELD_MAX", limit), \
                    mock.patch.object(outbox.fcntl, "ioctl", side_effect=OSError(errno.EXDEV, "other disk")):
                box = self.pass_over([src])
                self.assertEqual(sum(p.is_symlink() for p in box.paths[0].iterdir()), min(limit, 6))
                (names, data) = zip(*[(n, p.read_bytes()) for p, n, st in archive._archive_members(box.paths)
                                      if n.endswith(".bin")])
                self.assertEqual({os.path.basename(n): d for n, d in zip(names, data)}, want)
                box.close()
                self.assertEqual(outbox.Outbox._held, 0)
                self.assertFalse(box.dir.exists())

    def test_paths_stay_inside(self):
        box = outbox.Outbox(self.dir / "out")
        self.addCleanup(box.close)
        for bad in ("../x", "/etc/x", "a/../../x", "..", ""):
            fd = os.open(__file__, os.O_RDONLY)
            try:
                box.add_file(bad, fd)
            except OSError:
                pass  # its folder does not exist
        for p in box.paths:
            self.assertEqual(p.parent, box.dir)
        self.assertEqual([p.name for p in (self.dir / "out").iterdir()], [box.dir.name])

    def test_only_regular_files(self):
        os.mkfifo(self.dir / "pipe")
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            self.pass_over([self.dir / "pipe"])


class EngineTests(unittest.TestCase):
    """An engine on ::1 whose radio does nothing."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        self.calls = []
        info = SimpleNamespace(name="lo", ifindex=1, mac="02:00:00:00:00:01", ipv6_link_local="::1", is_up=True)
        self.quiet = lambda *a, **k: None
        self.link = (info.ifindex, True, True)
        for name, fake in {
            "get_interface_info": lambda *a, **k: info,
            "quiet_start": lambda *a, **k: self.quiet(*a, **k),
            "ensure_interface_up": lambda *a, **k: info,
            "bring_interface_down": lambda *a, **k: self.calls.append("down"),
            "link_state": lambda *a, **k: self.link,
            "set_awdl_arpa": lambda *a, **k: None,
            "set_awdl_service_tlvs": lambda *a, **k: None,
            "clear_awdl_service_tlvs": lambda *a, **k: None,
            "read_awdl_link_peers": lambda *a, **k: [],
            "read_awdl_service_peers": lambda *a, **k: [],
        }.items():
            p = mock.patch.object(awdl, name, fake)
            p.start()
            self.addCleanup(p.stop)
        self.fake_mdns = mock.MagicMock()
        self.fake_mdns.return_value.peers.return_value = []
        p = mock.patch.object(engine_mod, "LinkLocalMdns", self.fake_mdns)
        p.start()
        self.addCleanup(p.stop)
        self.events = []
        self.e = Engine(emit=lambda k, v: self.events.append((k, v)), ifname="lo", computer_name="Air", ble=False,
                        quic=False, port=0, quiet_start=0, neighbors=False, staging_dir=d / "in",
                        cert_dir=d / "tls", trust_path=d / "trust.json", ask_timeout=5)
        self.addCleanup(self.e.shutdown)

    def on(self):
        self.e.set_enabled(True)
        wait_for(lambda: self.e.enabled, "AWDL to be on")

    def test_off_while_starting(self):
        entered = threading.Event()

        def quiet(_if, _seconds, stop=None):
            entered.set()
            stop.wait(20)
        self.quiet = quiet
        self.e.set_enabled(True)
        self.assertTrue(entered.wait(5))
        t0 = time.monotonic()
        self.e.set_enabled(False)
        self.assertLess(time.monotonic() - t0, 2)
        wait_for(lambda: "down" in self.calls, "the interface to go down")
        self.assertEqual((self.e.enabled, self.e.status), (False, "off"))
        self.quiet = lambda *a, **k: None
        self.on()  # and it still turns on

    def test_failed_start_undoes_everything(self):
        self.fake_mdns.return_value.start.side_effect = OSError("no multicast")
        self.e.set_enabled(True)
        wait_for(lambda: self.e.status == "error", "the error")
        self.assertIn("no multicast", self.e.status_detail)
        self.assertFalse(self.e.enabled)
        self.assertIn("down", self.calls)
        self.fake_mdns.return_value.start.side_effect = None
        self.on()

    def test_a_failed_start_is_tried_again(self):
        """The radio was busy, or the port: nobody should have to notice and press the button again."""
        with mock.patch.object(engine_mod, "RETRY_AFTER", (0.1, 0.1, 30)):
            self.fake_mdns.return_value.start.side_effect = [OSError("busy"), OSError("busy"), None]
            self.e.set_enabled(True)
            wait_for(lambda: self.e.enabled, "AWDL to be on")
            told = ["starting", "error"] * 2 + ["starting", "on"]
            wait_for(lambda: [v["status"] for k, v in self.events if k == "state"] == told, "it to say so")
            # turned off between two tries, it stays off
            self.e.set_enabled(False)
            self.fake_mdns.return_value.start.side_effect = OSError("busy")
            self.e.set_enabled(True)
            wait_for(lambda: self.e.status == "error", "the error")
            self.assertTrue(self.e.state()["wanted"])
            self.e.set_enabled(False)
            time.sleep(0.3)
            self.assertEqual((self.e.status, self.e.starting, self.e.state()["wanted"]), ("off", False, False))

    def test_waits_for_the_interface(self):
        with mock.patch.object(engine_mod, "LINK_CHECK", 0.05):
            with mock.patch.object(awdl, "get_interface_info", lambda *a, **k: None):
                self.e.set_enabled(True)
                self.assertEqual((self.e.status, self.e.state()["wanted"]), ("unavailable", True))
                time.sleep(0.2)
                self.assertEqual(len(self.events), 1)  # and says so once
            wait_for(lambda: self.e.enabled, "AWDL to be on")

    def test_starts_again_when_the_interface_is_lost(self):
        good = self.link
        with mock.patch.object(engine_mod, "LINK_CHECK", 0.0), mock.patch.object(self.e, "_loop"):
            for bad in ((0, False, False), (good[0] + 1, True, True), (good[0], False, False), (good[0], True, False)):
                self.on()
                first = self.e._server
                self.e._last_link_check = self.e._last_query = self.e._last_poll = 0.0
                for self.link in [bad] * (engine_mod.LINK_CHECKS_BAD - 1) + [good, bad]:  # a moment is nothing
                    self.e._tick()
                self.assertEqual((self.e._server, self.e.status), (first, "on"))
                for _ in range(engine_mod.LINK_CHECKS_BAD - 1):
                    self.e._tick()
                wait_for(lambda: self.e.enabled and self.e._server not in (None, first), f"a new start after {bad}")
                self.e.set_enabled(False)

    def test_a_cancelled_start_leaves_the_next_one_alone(self):
        self.on()
        old = threading.Event()
        old.set()
        self.e._start(old)
        self.assertTrue(self.e._start_once(old))
        self.assertTrue(self.e.enabled)
        self.assertEqual(self.calls, [])

    def test_error_after_it_was_on(self):
        self.e.set_receive_mode("everyone")
        with mock.patch.object(self.e, "_open_window_locked", side_effect=RuntimeError("the window")):
            self.e.set_enabled(True)
            wait_for(lambda: self.e.status == "error", "the error")
        self.assertFalse(self.e.enabled)
        self.assertIn("down", self.calls)
        self.on()

    def test_everyone_for_ten_minutes(self):
        now = 1000.0
        with mock.patch.object(engine_mod, "_boottime", lambda: now):
            with self.assertRaises(RuntimeError):  # nothing to begin while AWDL is off
                self.e.set_receive_mode("everyone", 600)
            self.on()

            def limited(before):
                self.e.set_receive_mode(before)
                self.e.set_receive_mode("everyone", 600)
                st = self.e.state()
                self.assertEqual((st["receive_mode"], st["remaining"]), ("everyone", 600))
                self.assertAlmostEqual(st["until"], time.time() + 600, delta=5)
                return st["lasting_mode"]
            for before, after in (("off", "off"), ("contacts", "contacts"), ("everyone", "contacts")):
                self.assertEqual(limited(before), after)
                now += 599
                self.e._tick()
                self.assertEqual(self.e.state()["receive_mode"], "everyone")
                self.events.clear()
                now += 1
                self.e._tick()
                st = self.e.state()
                self.assertEqual((st["receive_mode"], st["receiving"], st["until"]), (after, after != "off", 0))
                self.assertEqual([v["receive_mode"] for k, v in self.events if k == "state"], [after])
                t, out = self.ask()  # a stranger, once the time is up
                t.join(3)
                self.assertEqual(out, [False])
            # changing one's mind, and turning AWDL off and on, both end the time limit
            limited("contacts")
            self.e.set_receive_mode("everyone")
            self.assertEqual(self.e.state()["until"], 0)
            limited("contacts")
            self.e.set_enabled(False)
            self.assertEqual(self.e.state()["receive_mode"], "contacts")
            self.on()
            self.assertEqual((self.e.state()["receive_mode"], self.e.state()["until"]), ("contacts", 0))

    def ask(self, sender="Phone", remote="fe80::1", gone=lambda: False, sid="", files=("a",), items=()):
        offer = SimpleNamespace(sender_name=sender, sender_model="iPhone", sender_id=sid,
                                files=[{"FileName": f} for f in files], items=list(items), icon=b"", total_bytes=1,
                                remote_addr=remote, gone=gone, granted=False)
        out = []
        t = threading.Thread(target=lambda: out.append(self.e._on_ask(offer)))
        t.start()
        self.addCleanup(t.join, 10)
        return t, out

    def test_offers(self):
        self.on()
        self.e.set_receive_mode("everyone", 0)
        gone = threading.Event()
        t, out = self.ask(gone=gone.is_set)
        wait_for(self.e.offers, "the request")
        gone.set()  # the sender gave up
        t.join(3)
        self.assertEqual((out, self.e.offers()), ([False], []))
        self.assertIn(("offer-closed", "gone"), [(k, v.get("outcome")) for k, v in self.events])
        # one device cannot fill the screen with requests
        waiting = [self.ask() for _ in range(MAX_OFFERS_PER_PEER + 2)]
        wait_for(lambda: sum(not t.is_alive() for t, _ in waiting) == 2, "the surplus to be turned down")
        self.assertEqual(len(self.e.offers()), MAX_OFFERS_PER_PEER)
        for o in self.e.offers():
            self.e.answer(o["id"], False)

    def say(self, yes=True):
        """Answer the request that is waiting."""
        self.assertTrue(self.e.answer(wait_for(self.e.offers, "the request")[0]["id"], yes))

    def links(self):
        return [(v["value"], v["auto_open"]) for k, v in self.events if k == "handoff"]

    def test_who_is_let_in_without_asking(self):
        self.on()
        self.e.set_receive_mode("contacts", 0)
        self.e.trust_device("Phone", sender_id="abc")
        self.e.trust_device("Tablet")  # known by its name only
        t, out = self.ask("Phone", sid="ABC", files=(), items=[{"URL": "https://a.example"}])
        t.join(3)
        self.assertEqual(out, [True])
        t, out = self.ask("Tablet", files=(), items=[{"URL": "https://b.example"}])
        self.say()
        t.join(3)
        t, out = self.ask("Phone", sid="other")  # somebody who took the name
        t.join(3)
        self.assertEqual(out, [False])
        # a page opens only where the user said yes
        self.assertEqual(self.links(), [("https://a.example", False), ("https://b.example", True)])

    def upload(self, t, *names):
        """What a server does with one upload of the transfer the engine began last."""
        tid = self.e.transfers()[-1]["id"]
        grant = self.e._uploads.take("fe80::1")
        self.assertEqual(grant.id, tid)
        paths = []
        for n in names:
            p = self.e.staging_dir.resolve() / n
            p.write_bytes(build_webloc_bytes(f"https://{n}.example") if n.endswith(".webloc") else b"x")
            paths.append(p)
        self.e._on_upload_start("u1", "fe80::1", 0, lambda: None, grant.id)
        self.e._on_received_upload("u1", paths, "fe80::1")
        self.e._on_upload_end("u1", "fe80::1", True, "")
        return next(x for x in self.e.transfers() if x["id"] == tid)

    def test_a_device_with_an_odd_instance(self):
        """The instance is the device's own word: it must not reach a command line as it is."""
        self.on()
        for i, inst in enumerate(("0a1b2c3d4e5f", "x;touch y", "-h", "a.b", "a'b")):
            self.e._on_mdns_peer(SharePeer(instance_id=inst, service_name="", host_name="h.local.", port=1,
                                           ipv6=f"fe80::{i + 1}"))
        ids = [p["id"] for p in self.e.peers()]
        self.assertEqual(len(set(ids)), 5)
        self.assertIn("0a1b2c3d4e5f", ids)
        for i in ids:
            self.assertRegex(i, r"^[0-9a-z]+$")
        self.e._on_mdns_peer_gone("x;touch y")
        self.assertEqual(len(self.e.peers()), 4)

    def test_links_that_nobody_was_asked_about(self):
        self.on()
        self.e.set_receive_mode("everyone", 0)
        for asked, sent, want in (("photo.jpg", ("photo.jpg", "x.webloc"), []),
                                  ("a.webloc", ("a.webloc",), [("https://a.webloc.example", True)]),
                                  ("b.webloc", ("b.webloc", "c.webloc"),
                                   [("https://b.webloc.example", False), ("https://c.webloc.example", False)])):
            self.events.clear()
            t, _ = self.ask(files=(asked,))
            self.say()
            t.join(3)
            got = self.upload(t, *sent)
            self.assertEqual((got["state"], got["files"]), ("done", sorted(sent)))
            self.assertEqual(self.links(), want)

    def test_cancel_one_of_two(self):
        self.on()
        self.e.set_receive_mode("everyone", 0)
        for name in ("one", "two"):
            t, _ = self.ask(files=(name,))
            self.say()
            t.join(3)
        first, second = [t["id"] for t in self.e.transfers()]
        self.assertTrue(self.e.cancel(first))
        self.assertEqual(self.e._uploads.take("fe80::1").id, second)
        self.assertEqual([t["state"] for t in self.e.transfers()], ["cancelled", "receiving"])

    def test_cancel_while_saving(self):
        go = threading.Event()
        self.addCleanup(go.set)
        self.e.deliver = lambda paths, t: go.wait(10) and paths
        self.on()
        self.e.set_receive_mode("everyone", 0)
        t, _ = self.ask()
        self.say()
        t.join(3)
        got = self.upload(t, "a")
        self.assertEqual(got["state"], "receiving")
        self.assertFalse(self.e.cancel(got["id"]))
        threading.Timer(0.3, go.set).start()
        self.e.shutdown()  # waits for it
        self.assertEqual([x["state"] for x in self.e.transfers()], ["done"])

    @staticmethod
    def phone_at(port):
        return SharePeer(instance_id="abc", service_name="abc._airdrop._tcp.local.", host_name="iphone.local.",
                         ipv6="::1", port=port, flags=1)

    def sending_to(self, phone, wait=0.02, patience=5.0):
        """Send a file to @phone, a function called with the port and on_asking for every try."""
        class Client:
            def __init__(self, ipv6, port, **_):
                self.port = port

            def send_files(self, _paths, on_asking, progress):
                phone(self.port, on_asking)

            def abort(self):
                pass
            close = abort
        for name, value in (("ShareClient", Client), ("REFUSED_AGAIN", wait), ("REFUSED_FOR", patience)):
            p = mock.patch.object(engine_mod, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.on()
        self.e._on_mdns_peer(self.phone_at(8770))
        f = Path(self.tmp.name) / "f"
        f.write_text("x")
        return self.e.send(self.e.peers()[0]["id"], [f])

    def ended(self, tid):
        return wait_for(lambda: [t for t in self.e.transfers() if t["id"] == tid and t["state"] not in
                                 ("waiting", "sending")], "it to end")[0]

    REFUSED = OSError("TCP connect to port 8770 failed after 0.3 s: [Errno 111] Connection refused")

    def test_a_phone_that_is_still_waking_up(self):
        """It is in the list already, but refuses connections until its receiver runs, on a new port here."""
        ports = []

        def phone(port, _asking):
            ports.append(port)
            if len(ports) == 3:
                self.e._on_mdns_peer_gone("abc")
                self.e._on_mdns_peer(self.phone_at(8771))
            if port == 8770:
                raise self.REFUSED
        t = self.ended(self.sending_to(phone))
        self.assertEqual((t["state"], t["error"], ports), ("done", "", [8770] * 3 + [8771]))

    def test_a_phone_that_keeps_refusing(self):
        tries = []

        def phone(*_):
            tries.append(1)
            raise self.REFUSED
        t = self.ended(self.sending_to(phone, patience=0.2))
        self.assertEqual(t["state"], "failed")
        self.assertIn("Everyone for 10 Minutes", t["error"])
        self.assertGreater(len(tries), 2)

    def test_no_second_question(self):
        """Refused after the person at the other end was asked: once is enough."""
        tries = []

        def phone(_port, asking):
            tries.append(1)
            asking({})
            raise self.REFUSED
        self.assertEqual(self.ended(self.sending_to(phone))["state"], "failed")
        self.assertEqual(len(tries), 1)

    def test_cancel_and_off_while_a_phone_refuses(self):
        for stop in (self.e.cancel, lambda _tid: self.e.set_enabled(False)):
            tries = []

            def phone(*_):
                tries.append(1)
                raise self.REFUSED
            tid = self.sending_to(phone, wait=0.3)
            wait_for(lambda: tries, "the first try")
            t0 = time.monotonic()
            stop(tid)
            self.assertIn(self.ended(tid)["state"], ("cancelled", "failed"))
            self.assertLess(time.monotonic() - t0, 2)
            self.assertEqual(len(tries), 1)

    def test_history_is_bounded(self):
        with self.e._lock:
            for i in range(engine_mod.KEEP_FINISHED + 30):
                self.e._add_transfer_locked(Transfer(id=f"x{i}", direction="in", peer="P", files=[], state="done"))
        self.assertLessEqual(len(self.e.transfers()), engine_mod.KEEP_FINISHED + 1)

    def test_loop_survives_an_error(self):
        self.on()
        with mock.patch.object(self.e, "_tick", side_effect=RuntimeError("once")) as tick, \
                self.assertLogs(engine_mod.LOG, "ERROR"):
            wait_for(lambda: tick.call_count >= 2, "a second round")
        self.assertTrue(self.e._loop_thread.is_alive())


class SmallTests(unittest.TestCase):
    def test_sender_id_stays(self):
        self.assertEqual(trust.own_sender_id(), trust.own_sender_id())
        self.assertNotIn(Path("/etc/machine-id").read_text().strip() if Path("/etc/machine-id").exists() else "?",
                         trust.own_sender_id())

    def test_gzip_bomb_is_not_unpacked(self):
        with tempfile.TemporaryDirectory() as d:
            x = archive.StreamingArchiveExtractor(Path(d), content_encoding="gzip", max_total_bytes=1 << 20)
            src = Path(d) / "zeros"
            src.write_bytes(bytes(8 << 20))
            data = gzip.compress(b"".join(archive.iter_cpio_odc_chunks([src])))
            src.unlink()
            with self.assertRaises(Exception):
                for i in range(0, len(data), 4096):
                    x.feed(data[i:i + 4096])
            x.abort()
            self.assertEqual(list(Path(d).iterdir()), [])


class TrayTests(unittest.TestCase):
    def setUp(self):
        try:
            from aurora_awdl.tray import Tray
        except (ImportError, ValueError):
            self.skipTest("PyGObject not installed")
        self.answers = []
        self.state = {"enabled": True, "receive_mode": "everyone"}
        self.transfers = []
        self.app = SimpleNamespace(
            offers={}, tray_state=lambda: self.state, tray_peers=lambda: [], show_window=None, quit_tray=None,
            set_enabled=None, set_receive_mode=None, tray_active_transfers=lambda: self.transfers,
            answer=lambda oid, yes: self.answers.append((oid, yes)))
        self.tray = Tray(self.app)
        self.tray.conn = object()
        self.sent = []
        self.tray._emit_menu = lambda name, _p: self.sent.append(name)
        self.tray._emit_item = lambda name, _p: self.sent.append(name)

    def ids(self, label):
        return [i + self.tray.first_id for i, it in enumerate(self.tray.items) if it.label == label]

    def test_progress_leaves_the_menu_alone(self):
        self.transfers = [{"direction": "in", "done": 1}]
        self.tray.rebuild()
        self.sent.clear()
        for n in range(20):
            self.transfers = [{"direction": "in", "done": n}]
            self.tray.rebuild()
        self.assertEqual(self.sent, [])

    def test_a_time_limit(self):
        self.state = {"enabled": True, "receive_mode": "everyone", "lasting_mode": "contacts",
                      "until": int(time.mktime((2026, 1, 2, 14, 32, 0, 0, 0, -1)))}
        self.tray.rebuild()
        self.assertEqual(self.tray._status()[3], "On · Everyone until 14:32, then Known Devices Only")
        self.assertEqual([it.label for it in self.tray.items if it.check], ["AWDL", "Receiving: Everyone for 10 Minutes"])

    def test_a_late_click_hits_nothing_else(self):
        same = {"sender": "Phone", "files": [{"name": "a.jpg"}]}
        self.app.offers = {"o1": {"id": "o1", **same}}
        self.tray.rebuild()
        old = self.ids("Accept")[0]
        self.app.offers = {"o2": {"id": "o2", **same}}  # looks the same, is another request
        self.tray.rebuild()
        self.assertFalse(self.tray._event(old, "clicked"))
        with mock.patch("aurora_awdl.tray.GLib.idle_add", lambda f: f()):
            self.assertTrue(self.tray._event(self.ids("Accept")[0], "clicked"))
        self.assertEqual(self.answers, [("o2", True)])


class BleTests(unittest.TestCase):
    def test_a_name_that_is_not_utf8(self):
        """btmon prints device names as they come; one bad byte ended the listener."""
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d) / "btmon"
            fake.write_bytes(b"#!/bin/sh\nprintf '> HCI Event\\n  Name: \\377\\376\\n'\nsleep 5\n")
            fake.chmod(0o755)
            lst = ble.BlueZWakeListener()
            with mock.patch.dict(os.environ, {"PATH": f"{d}:{os.environ['PATH']}"}), \
                    mock.patch.object(ble.shutil, "which", side_effect=lambda n: str(fake) if n == "btmon" else None):
                if not lst.start():
                    self.skipTest("the listener needs more than btmon here")
                time.sleep(0.5)
                threads = [t for t in threading.enumerate() if "btmon" in t.name or "ble" in t.name]
                lst.stop()
            self.assertTrue(threads, "the listener's thread ended")


if __name__ == "__main__":
    unittest.main()
