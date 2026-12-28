# SPDX-License-Identifier: GPL-2.0-only
"""The clipboard shared with a paired device: both ends in one process, over real connections."""

import hashlib
import os
from pathlib import Path
import random
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from aurora_awdl import clipfs, cliplink, clipshare
from aurora_awdl.clipcopy import HTML, PNG, TEXT, ClipError, Copy, list_inside, open_inside, split_path
from aurora_awdl.clipdata import URI_LIST, files_content, paths_of
from aurora_awdl.cliplink import Board, ClipHub
from aurora_awdl.clippair import Devices, Identity, Joiner, call, client_context, code_for, request
from aurora_awdl.clipshare import KDE_CUT, ClipShare
from aurora_awdl.wlclip import SECRET_MIME, TEXT_MIMES, Selection, text_content
from tests.test_robust import wait_for

ROOT = Path(__file__).resolve().parent.parent
BLOB = random.Random(2).randbytes(3_000_000)


class Desk:
    """A desktop's clipboard, without the desktop."""

    def __init__(self):
        self.content, self.serial, self.own, self.share = {}, 0, False, None

    def selection(self):
        return Selection(self.serial, tuple(self.content), self.serial)

    def offer(self, content, on_gone=None):
        self.content, self.serial, self.own = dict(content), self.serial + 1, True
        return "t"

    def read(self, sel, mime, limit=1 << 30, timeout=0):
        raw = self.content.get(mime) if sel.serial == self.serial else None
        raw = raw() if callable(raw) else raw
        return raw if raw is not None and len(raw) <= limit else None

    def read_text(self, sel, limit=1 << 30):
        raw = self.read(sel, sel.pick(*TEXT_MIMES), limit)
        return None if raw is None else raw.decode()

    def is_secret(self, sel):
        return SECRET_MIME in sel.mimes

    def copy(self, content):
        """The user copies something."""
        self.content, self.serial, self.own = dict(content), self.serial + 1, False
        self.share.local_change(self.selection())

    @property
    def text(self):
        return self.read_text(self.selection()) if self.selection().pick(*TEXT_MIMES) else None


class Pasteboard(Board):
    """A Mac's clipboard, without the Mac."""

    def __init__(self):
        self.new, self.data, self.files, self.puts = None, {}, [], 0

    def news(self):
        new, self.new = self.new, None
        return new

    def put(self, data, files):
        self.data, self.files, self.puts = dict(data), list(files), self.puts + 1

    def copy(self, *a, **kw):
        self.new = Copy(*a, **kw)
        return self.new

    @property
    def text(self):
        return self.data.get(TEXT, b"").decode()


class Pair(unittest.TestCase):
    """A desktop that shares, and a Mac. They find each other by address: no network is needed."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.desk, self.board = Desk(), Pasteboard()
        self.copies, self.notices, self.asked, self.ended = [], [], [], []
        self.share = self.make_share()
        self.found = []
        for a in ("RETRY", "POLL"):
            old = getattr(cliplink, a)
            self.addCleanup(setattr, cliplink, a, old)
        cliplink.RETRY, cliplink.POLL = (0.0, 0.05, 0.1), 0.02
        self.hub = None

    def make_share(self, port=0):
        s = ClipShare(self.dir / "linux", self.desk, self.dir / "mount", name=lambda: "desk", port=port,
                      where=lambda: None)
        s.on_copy = lambda *a: self.copies.append(a)
        s.on_notice = self.notices.append
        s.on_pair = lambda *a: self.asked.append(a)
        s.on_pair_end = lambda *a: self.ended.append(a)
        self.desk.share = s
        self.addCleanup(s.stop)
        s.start()
        return s

    @property
    def addr(self):
        return ("127.0.0.1", self.share.port)

    def join(self, same_here=True, same_there=True, folder="mac", name="Studio"):
        me, known = Identity(self.dir / folder), Devices(self.dir / folder / "devices.json")
        j = Joiner(me, name, "mac", [self.addr])
        code = j.start()
        wait_for(lambda: self.asked and self.asked[-1][2] == code, "the question")
        t = threading.Timer(0.05, self.share.answer, [same_there])
        t.start()
        ok = j.confirm(same_here, known)
        t.join()
        return ok

    def pair(self):
        self.share.open_pairing()
        self.assertTrue(self.join())
        self.run_hub()

    def run_hub(self):
        self.hub = ClipHub(self.dir / "mac", self.board, self.dir / "cache", on_notice=self.notices.append,
                           find=lambda ident: [cliplink.Found(ident, "desk", False, [self.addr])])
        t = threading.Thread(target=self.hub.run, daemon=True)
        t.start()

        def end():
            self.hub.stop()
            t.join(5)
        self.addCleanup(end)
        wait_for(lambda: self.share.devices()[0]["online"] and self.hub.links and self.link.online and
                 self.link._after >= 0, "the link")

    @property
    def link(self):
        return next(iter(self.hub.links.values()))


class PairingTests(Pair):
    def test_pair(self):
        self.assertFalse(self.share.running, "nobody may call, so nobody can")
        self.assertEqual(self.share.txt(), {"v": "1"})
        self.share.open_pairing()
        self.assertEqual(self.share.txt(), {"v": "1", "pair": "1", "name": "desk"})
        self.assertTrue(self.join())
        self.assertEqual(self.asked[0][:2], ("Studio", "mac"))
        self.assertRegex(self.asked[0][2], r"^\d{6}$")
        self.assertEqual(([d["name"] for d in self.share.devices()], self.ended[0][1]), (["Studio"], ""))
        self.assertEqual([d["name"] for d in Devices(self.dir / "mac" / "devices.json").all()], ["desk"])
        self.assertFalse(self.share.pairing.open)
        self.assertEqual((self.dir / "linux" / "key.pem").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.dir / "linux" / "devices.json").stat().st_mode & 0o777, 0o600)

    def test_no_means_no(self):
        for here, there in ((True, False), (False, True)):
            self.share.open_pairing()
            self.assertFalse(self.join(here, there))
            self.assertEqual((self.share.devices(), self.ended[-1][0]), ([], None))
            self.assertEqual(Devices(self.dir / "mac" / "devices.json").all(), [])

    def test_only_while_it_is_open(self):
        self.share.open_pairing()
        me, addr = Identity(self.dir / "mac"), [self.addr]
        self.share.pairing.set_open(0)  # the server is still there
        with self.assertRaisesRegex(ClipError, "first"):
            Joiner(me, "x", "mac", addr).start()
        self.share.pairing.set_open(60)
        Joiner(me, "x", "mac", addr).start()
        with self.assertRaisesRegex(ClipError, "busy"):
            Joiner(me, "y", "mac", addr).start()
        self.share.close_pairing()
        self.assertFalse(self.share.running)
        with self.assertRaises(OSError):
            Joiner(me, "x", "mac", addr).start()

    def test_somebody_in_the_middle(self):
        """The digits depend on both certificates and both numbers, and the first number is promised."""
        a, b = Identity(self.dir / "a"), Identity(self.dir / "b")
        self.assertNotEqual(code_for(a.pem, b.pem, "1" * 32, "2" * 32), code_for(a.pem, a.pem, "1" * 32, "2" * 32))
        self.assertNotEqual(code_for(a.pem, b.pem, "1" * 32, "2" * 32), code_for(a.pem, b.pem, "1" * 32, "3" * 32))
        self.share.open_pairing()
        ctx, addr = client_context(None), [self.addr]
        r = call(addr, ctx, "POST", "/pair/1", {"name": "x", "cert": a.pem, "commit": "0" * 64})
        with self.assertRaises(ClipError):
            call(addr, ctx, "POST", "/pair/2", {"session": r["session"], "nonce": "1" * 32})
        self.assertEqual(self.asked, [])
        for bad in ("", "x", a.pem + a.pem, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"):
            with self.assertRaises(ClipError):
                call(addr, ctx, "POST", "/pair/1", {"cert": bad, "commit": "0" * 64})

    def test_strangers(self):
        self.share.open_pairing()
        self.assertTrue(self.join())
        self.share.open_pairing()  # so that there is something to talk to
        host = self.share.me.pem
        with request([self.addr], client_context(None), "GET", "/wait?after=-1") as r:
            self.assertEqual(r.status, 401)
        with self.assertRaises((OSError, ClipError)):
            call([self.addr], client_context(Identity(self.dir / "other"), host), "GET", "/wait?after=-1")
        # and a device does not talk to somebody else at the address of its computer
        with self.assertRaises(ssl.SSLError):
            call([self.addr], client_context(Identity(self.dir / "mac"), Identity(self.dir / "other").pem), "GET", "/wait")


class CopyTests(Pair):
    def setUp(self):
        super().setUp()
        self.pair()

    def test_text_both_ways(self):
        t0 = time.monotonic()
        self.desk.copy({**text_content("from Linux ü"), HTML: b"<b>x</b>"})
        wait_for(lambda: self.board.puts, "the paste on the Mac")
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertEqual(self.board.data, {TEXT: "from Linux ü".encode(), HTML: b"<b>x</b>"})
        self.board.copy({TEXT: b"from the Mac", HTML: b"<i>y</i>"})
        wait_for(lambda: self.copies, "the paste on Linux")
        self.assertEqual((self.desk.text, self.desk.content[HTML], self.copies), ("from the Mac", b"<i>y</i>",
                                                                                  [("Studio", "text")]))
        time.sleep(0.3)
        self.assertEqual((self.board.puts, len(self.copies)), (1, 1), "neither comes back")

    def test_it_is_not_sent_round(self):
        """Clipboard managers on both sides put what came once more."""
        self.desk.copy(text_content("once"))
        wait_for(lambda: self.board.puts, "the paste")
        self.board.copy({TEXT: b"once"})
        time.sleep(0.3)
        self.assertEqual(self.copies, [])
        self.board.copy({TEXT: b"back"})
        wait_for(lambda: self.copies, "the other way")
        self.desk.copy(text_content("back"))
        time.sleep(0.3)
        self.assertEqual(self.board.puts, 1)

    def test_the_same_text_again(self):
        """Later than any program would do it by itself: the user of the Mac has copied it once more."""
        with mock.patch.object(cliplink, "ECHO", 0.3):
            for n in (1, 2):
                self.board.copy({TEXT: b"A"})
                wait_for(lambda: len(self.copies) == n, "it")
                self.board.copy({TEXT: b"A"})
                time.sleep(0.4)
                self.assertEqual(len(self.copies), n)

    def test_large_text_and_pictures(self):
        text = "line of text\n" * 60000
        self.desk.copy(text_content(text))
        wait_for(lambda: self.board.puts == 1, "the text")
        self.assertEqual(self.board.text, text)
        self.desk.copy({PNG: BLOB, "image/bmp": b"no"})
        wait_for(lambda: self.board.puts == 2, "the picture")
        self.assertEqual(self.board.data, {PNG: BLOB})
        made = []
        self.board.copy(lazy={PNG: lambda: (made.append(1), BLOB[::-1])[1]})
        wait_for(lambda: self.copies, "the news of it")
        self.assertEqual(self.desk.content[PNG](), BLOB[::-1])
        self.assertEqual((made, self.copies[0][1]), ([1], "picture"))
        self.board.copy({TEXT: text.encode() * 2})
        wait_for(lambda: len(self.copies) == 2, "the text")
        self.assertEqual(self.desk.text, text * 2)

    def test_secrets_stay(self):
        self.desk.copy({**text_content("pw"), SECRET_MIME: b"secret"})
        self.board.copy()
        time.sleep(0.3)
        self.assertEqual((self.board.puts, self.copies), (0, []))
        self.link.kick()  # it asks again, and is not told either
        time.sleep(0.3)
        self.assertEqual(self.board.puts, 0)

    def test_the_newer_one_wins(self):
        """Both copied while they could not reach each other."""
        self.share.stop()
        wait_for(lambda: not self.link.online, "the end")
        self.board.copy({TEXT: b"older"})
        time.sleep(0.2)
        self.share.start()
        self.desk.copy(text_content("newer"))
        wait_for(lambda: self.board.text == "newer", "the newer one")
        time.sleep(0.2)
        self.assertEqual((self.desk.text, self.copies), ("newer", []))
        self.share.stop()
        wait_for(lambda: not self.link.online, "the end")
        self.board.copy({TEXT: b"newest"})
        self.share.start()
        wait_for(lambda: self.desk.text == "newest", "what was copied meanwhile")
        self.assertEqual(self.board.puts, 1)

    def test_both_start_again(self):
        """What was copied before a start is not news: nothing is overwritten by it."""
        self.desk.copy(text_content("before"))
        wait_for(lambda: self.board.puts == 1, "the paste")
        port = self.share.port
        self.share.stop()
        self.share = self.make_share(port)
        self.board.copy({TEXT: b"mine"})
        wait_for(lambda: self.desk.text == "mine", "the paste")
        self.hub.stop()
        self.board = Pasteboard()
        self.run_hub()
        time.sleep(0.2)
        self.assertEqual(self.board.puts, 0)
        self.desk.copy(text_content("after"))
        wait_for(lambda: self.board.text == "after", "the next one")

    def test_a_dead_connection(self):
        self.link.kick()
        self.desk.copy(text_content("still there"))
        wait_for(lambda: self.board.text == "still there", "the paste")
        self.share._server.hang_up()
        self.board.copy({TEXT: b"and back"})
        wait_for(lambda: self.desk.text == "and back", "the paste")

    def test_removed_here(self):
        self.share.remove(self.share.devices()[0]["id"])
        wait_for(lambda: not self.hub.known.all() and self.notices, "the other side to know")
        self.assertIn("desk no longer shares", self.notices[0])
        wait_for(lambda: not self.share.running, "the server to end")

    def test_removed_between_two_questions(self):
        """The device hears about it with the next one: after that nobody listens any more."""
        self.addCleanup(setattr, clipshare, "CHECK", clipshare.CHECK)
        clipshare.CHECK = 0.05
        self.desk.copy(text_content("a new question"))
        wait_for(lambda: self.board.puts, "the paste")
        self.hub.stop()
        dev, ident = self.hub.known.all()[0], self.share.devices()[0]["id"]
        wait_for(lambda: not self.share._peers[ident].waiting, "the last question to end")
        ask = lambda n: call([self.addr], client_context(self.hub.me, dev["cert"]), "GET", f"/wait?after={n}")
        seq = ask(-1)["seq"]
        removing = threading.Thread(target=self.share.remove, args=(ident,))
        removing.start()
        wait_for(lambda: not self.share.devices(), "the removal")
        self.assertTrue(self.share.running)
        self.assertEqual(ask(seq), {"bye": True})
        removing.join(2)
        self.assertFalse(removing.is_alive())
        self.assertFalse(self.share.running)

    def test_removed_there(self):
        dev = self.hub.known.all()[0]
        call([self.addr], client_context(self.hub.me, dev["cert"]), "POST", "/bye", {})
        wait_for(lambda: not self.share.devices() and not self.share.running, "the end")

    def test_another_program_changes_the_list(self):
        Devices(self.dir / "linux" / "devices.json").remove(self.share.devices()[0]["id"])
        self.assertEqual(self.share.devices(), [])
        with self.assertRaises((OSError, ClipError)):
            call([self.addr], client_context(self.hub.me, self.share.me.pem), "GET", "/wait?after=-1")


class FileTests(Pair):
    def setUp(self):
        super().setUp()
        self.src = self.dir / "src"
        (self.src / "folder" / "deep" / "empty").mkdir(parents=True)
        (self.src / "folder" / "a.txt").write_bytes(b"a")
        (self.src / "folder" / "zero").write_bytes(b"")
        (self.src / "folder" / "deep" / "b ü.bin").write_bytes(BLOB)
        os.symlink("/etc/passwd", self.src / "folder" / "link")
        for i in range(60):
            (self.src / "folder" / f"n{i:03d}").write_bytes(b"%d" % i * 100)
        (self.src / "big.bin").write_bytes(BLOB * 3)
        os.utime(self.src / "big.bin", (1_600_000_000, 1_600_000_000))
        self.pair()

    def same(self, a, b):
        def tree(p):
            return {str(f.relative_to(p)): f.is_dir() or hashlib.sha256(f.read_bytes()).hexdigest()
                    for f in p.rglob("*") if not f.is_symlink()}
        self.assertEqual(tree(a), tree(b))

    def test_to_the_mac(self):
        self.desk.copy(files_content([self.src / "folder", self.src / "big.bin"]))
        wait_for(lambda: self.board.puts, "the files", 15)
        folder, big = self.board.files
        self.same(self.src / "folder", folder)
        self.assertFalse((folder / "link").exists())
        self.assertEqual((big.read_bytes(), big.stat().st_mtime), (BLOB * 3, 1_600_000_000))
        self.assertEqual(self.board.data, {})

    def test_too_much_for_the_mac(self):
        self.addCleanup(setattr, cliplink, "MAX_FILES", cliplink.MAX_FILES)
        cliplink.MAX_FILES = 1 << 20
        self.desk.copy(files_content([self.src / "big.bin"]))
        wait_for(lambda: self.notices, "the notice")
        self.assertIn("Copied on desk: that is too much for the clipboard (over 1 MB)", self.notices[0])
        self.assertEqual(self.board.puts, 0)

    def test_moved_files_stay(self):
        self.desk.copy({**files_content([self.src / "big.bin"]), KDE_CUT: b"1"})
        time.sleep(0.3)
        self.assertEqual(self.board.puts, 0)

    @unittest.skipUnless(clipfs.available(), "needs fusermount3")
    def test_from_the_mac(self):
        self.board.copy(files=[self.src / "folder", self.src / "big.bin"])
        wait_for(lambda: self.copies, "the news")
        self.assertEqual(self.copies, [("Studio", "2 files")])
        self.assertIn(SECRET_MIME, self.desk.content, "a clipboard manager does not load it")
        folder, big = paths_of(self.desk.content[URI_LIST])
        self.assertEqual((big.stat().st_size, big.stat().st_mtime), (len(BLOB) * 3, 1_600_000_000))
        self.assertEqual(big.read_bytes(), BLOB * 3)
        shutil.copytree(folder, self.dir / "pasted")
        self.same(self.src / "folder", self.dir / "pasted")
        with open(big, "rb") as fh:  # not from the start, and not to the end
            fh.seek(5_000_000)
            self.assertEqual(fh.read(1000), (BLOB * 3)[5_000_000:5_001_000])
        wait_for(lambda: not self.share._peers[self.link.hub.me.fp].wants, "nothing left to be sent")
        # What came from there is not told as copied here when a file manager copies it on
        self.desk.copy(files_content([big]))
        time.sleep(0.2)
        self.assertEqual(self.board.puts, 0)

    @unittest.skipUnless(clipfs.available(), "needs fusermount3")
    def test_the_mac_goes_away(self):
        self.addCleanup(setattr, clipshare, "PATIENCE", clipshare.PATIENCE)
        clipshare.PATIENCE = 0.5
        self.board.copy(files=[self.src / "big.bin", self.src / "folder" / "a.txt"])
        wait_for(lambda: self.copies, "the news")
        big, small = paths_of(self.desk.content[URI_LIST])
        (self.src / "folder" / "a.txt").unlink()
        with self.assertRaises(OSError):
            small.read_bytes()
        self.hub.stop()
        wait_for(lambda: not self.hub.links or not self.link.online, "the end")
        t0 = time.monotonic()
        with self.assertRaises(OSError):
            big.read_bytes()
        self.assertLess(time.monotonic() - t0, 2)

    @unittest.skipUnless(clipfs.available(), "needs fusermount3")
    def test_a_ticket_gets_lost(self):
        """The Mac cannot connect at the moment when it is to hand over a file."""
        real, failed = cliplink.request, []

        def flaky(addrs, ctx, method, path, *args, **kw):
            if method == "PUT" and not failed:
                failed.append(path)
                raise OSError("no route for a moment")
            return real(addrs, ctx, method, path, *args, **kw)
        with mock.patch.object(cliplink, "request", flaky):
            self.board.copy(files=[self.src / "big.bin"])
            wait_for(lambda: self.copies, "the news")
            self.assertEqual(paths_of(self.desk.content[URI_LIST])[0].read_bytes(), BLOB * 3)
        self.assertEqual(len(failed), 1)

    def test_nothing_else_can_be_read(self):
        for bad in ("../src/big.bin", "/etc/passwd", "deep/../../big.bin", "link", "deep", "", "a.txt/x", "a\0b"):
            with self.assertRaises(FileNotFoundError):
                os.close(open_inside(self.src / "folder", bad))
        os.close(open_inside(self.src / "folder", "deep/b ü.bin"))
        self.assertIsNone(split_path("a//b"))
        self.assertNotIn("link", [f["path"] for f in list_inside(self.src / "folder")])
        self.desk.copy(files_content([self.src / "folder"]))
        ctx, news = client_context(self.hub.me, self.share.me.pem), self.share._news
        for path, status in ((f"/clip/{news.id}/file?n=0&path=a.txt", 200), (f"/clip/{news.id}/file?n=0&path=../big.bin", 404),
                             (f"/clip/{news.id}/file?n=1", 404), (f"/clip/{news.id}/file?n=0&path=link", 404),
                             (f"/clip/{news.id}/type?type=text/plain", 404), ("/clip/x/file?n=0", 404),
                             (f"/clip/{news.id}/file?n=x", 400), ("/etc", 404)):
            with request([self.addr], ctx, "GET", path) as r:
                self.assertEqual(r.status, status, path)

    @unittest.skipUnless(clipfs.available(), "needs fusermount3")
    def test_names_from_a_bad_mac(self):
        ctx = client_context(self.hub.me, self.share.me.pem)
        call([self.addr], ctx, "POST", "/clip", {"id": "x", "age": 0, "files": [
            {"name": n, "size": 1} for n in ("../up", "a/b", "..", "", "same.txt", "same.txt")]})
        self.assertEqual([p.name for p in paths_of(self.desk.content[URI_LIST])], ["same.txt", "same 2.txt"])
        for bad in ({}, {"id": "x", "age": "?"}, {"id": "x", "data": {TEXT: "abc"}}):
            with self.assertRaises((ClipError, OSError)):
                call([self.addr], ctx, "POST", "/clip", bad)


NETWORK = """
ip link set lo up
ip link add lan0 type veth peer name lan1
for i in lan0 lan1; do echo 0 > /proc/sys/net/ipv6/conf/$i/accept_dad; ip link set $i up; done
ip addr add 10.9.0.1/24 dev lan0
ip route add default via 10.9.0.2 dev lan0
exec "$0" -m unittest tests.test_clipshare.InNetwork
"""


class NetworkTests(unittest.TestCase):
    def test_in_a_network_of_its_own(self):
        probe = subprocess.run(["unshare", "-rn", "true"], capture_output=True) if shutil.which("unshare") else None
        if probe is None or probe.returncode or not shutil.which("ip"):
            self.skipTest("needs unshare and ip")
        res = subprocess.run(["unshare", "-rn", "sh", "-ec", NETWORK, sys.executable], cwd=ROOT, capture_output=True,
                             text=True, timeout=60, env={**os.environ, "AURORA_TEST_NETWORK": "1"})
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


@unittest.skipUnless(os.environ.get("AURORA_TEST_NETWORK"), "run by NetworkTests")
class InNetwork(Pair):
    def make_share(self, port=0):
        self.where = clipshare.lan
        s = ClipShare(self.dir / "linux", self.desk, self.dir / "mount", name=lambda: "desk", port=port,
                      where=lambda: self.where())
        s.on_pair, s.on_pair_end, s.on_copy = (lambda *a: self.asked.append(a)), (lambda *a: self.ended.append(a)), \
            (lambda *a: self.copies.append(a))
        self.desk.share = s
        self.addCleanup(s.stop)
        s.start()
        return s

    def test_found(self):
        name, v4, v6 = clipshare.lan()
        self.assertEqual((name, v4, v6[:4]), ("lan0", "10.9.0.1", "fe80"))
        self.assertEqual(cliplink.discover(seconds=0.3), [])
        self.share.open_pairing()
        found = wait_for(lambda: cliplink.discover(seconds=0.5), "the desktop")
        self.assertEqual([(f.name, f.pairing, f.ident) for f in found], [("desk", True, self.share.me.fp[:16])])
        self.assertEqual(found[0].addrs[0], ("10.9.0.1", self.share.port))
        self.assertEqual((found[0].addrs[1][0][:4], found[0].addrs[1][2][:3]), ("fe80", "lan"))
        # by each of its addresses
        for addr in found[0].addrs:
            with request([addr], client_context(None), "GET", "/wait") as r:
                self.assertEqual(r.status, 401)
        me = Identity(self.dir / "mac")
        j = Joiner(me, "Studio", "mac", found[0].addrs)
        j.start()
        self.share.answer(True)
        self.assertTrue(j.confirm(True, Devices(self.dir / "mac" / "devices.json")))
        wait_for(lambda: self.share.txt() == {"v": "1"}, "the name to be gone")
        # it moves: another port, as after a restart with the usual one taken
        self.share.stop()
        self.share._want_port = 0
        self.hub = ClipHub(self.dir / "mac", self.board, self.dir / "cache")
        t = threading.Thread(target=self.hub.run, daemon=True)
        t.start()
        self.addCleanup(self.hub.stop)
        self.share.start()
        wait_for(lambda: self.hub.links and self.link.online, "it to be found again", 15)
        self.board.copy({TEXT: b"over the network"})
        wait_for(lambda: self.desk.text == "over the network", "the paste")


if __name__ == "__main__":
    unittest.main()
