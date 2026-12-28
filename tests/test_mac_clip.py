# SPDX-License-Identifier: GPL-2.0-only
"""The shared clipboard with the helper of a Mac, over real connections: the helper as it is installed on Macs,
and service/examples/clip.rs for the desktop. The clipboards themselves are made up.

    cargo build --example clip    (in service/)
"""

import base64
import hashlib
import itertools
import json
import os
from pathlib import Path
import queue
import random
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from urllib.parse import unquote, urlsplit

from tests.tools import ROOT, built, wait_for

sys.path.insert(0, str(ROOT / "mac"))
from aurora_clip import cliplink  # noqa: E402
from aurora_clip.clipcopy import HTML, PNG, TEXT, ClipError, Copy, list_inside, open_inside, split_path  # noqa: E402
from aurora_clip.cliplink import Board, ClipHub  # noqa: E402
from aurora_clip.clippair import Devices, Identity, Joiner, call, client_context, code_for, request  # noqa: E402

CLIP = built("examples/clip")
BLOB = random.Random(2).randbytes(3_000_000)
URI_LIST, KDE_CUT, SECRET_MIME = "text/uri-list", "application/x-kde-cutselection", "x-kde-passwordManagerHint"
FUSE = shutil.which("fusermount3") is not None and os.access("/dev/fuse", os.R_OK | os.W_OK)


def text_content(text):
    return {m: text.encode() for m in ("text/plain;charset=utf-8", "text/plain", "UTF8_STRING", "TEXT", "STRING")}


def files_content(paths):
    return {URI_LIST: "".join(p.as_uri() + "\r\n" for p in paths).encode()}


def paths_of(uri_list):
    return [Path(unquote(urlsplit(line).path)) for line in uri_list.decode().splitlines()]


class Desk:
    """The clipboard, and the user in front of it: they are in the other process."""

    def __init__(self):
        self.share = None

    def __contains__(self, mime):
        return mime in self.share.call("types")

    def __getitem__(self, mime):
        raw = self.share.call("read", mime=mime)
        if raw is None:
            raise KeyError(mime)
        return base64.b64decode(raw)

    def copy(self, content, **how):
        content = {m: base64.b64encode(raw).decode() for m, raw in content.items()}
        self.share.call("copy", content=content, **how)

    @property
    def text(self):
        return self["text/plain;charset=utf-8"].decode() if "text/plain;charset=utf-8" in self else None


class Share:
    """The desktop's side"""

    def __init__(self, test, port, lan=False):
        self.test, self.folder, self.ids, self.waiting = test, test.dir / "linux", itertools.count(), {}
        args = {"folder": str(self.folder), "mount": str(test.dir / "mount"), "port": port, "lan": lan}
        self.p = subprocess.Popen([CLIP, json.dumps(args)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.lock = threading.Lock()
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self):
        lists = {"copied": self.test.copies, "pair": self.test.asked, "pair_end": self.test.ended}
        for line in self.p.stdout:
            msg = json.loads(line)
            if "event" in msg:
                what, *args = msg["event"]
                if what == "notice":
                    self.test.notices.extend(args)
                else:
                    lists[what].append(tuple(args) if what != "pair" else (args[0], "mac", args[1]))
            else:
                self.waiting.pop(msg["id"]).put(msg)

    def call(self, op, **args):
        n, q = next(self.ids), queue.Queue()
        self.waiting[n] = q
        with self.lock:
            if self.p.stdin.closed:
                raise OSError("it has ended")
            self.p.stdin.write(json.dumps({"id": n, "op": op, **args}) + "\n")
            self.p.stdin.flush()
        answer = q.get(timeout=30)
        if "error" in answer:
            raise OSError(answer["error"])
        return answer["ok"]

    def end(self):
        self.p.stdin.close()
        code = self.p.wait(10)
        self.reader.join(5)
        self.p.stdout.close()
        assert code == 0, code

    def start(self):
        self.call("start")

    def stop(self):
        self.call("stop")

    def open_pairing(self, seconds=60):
        self.call("open", time=seconds)

    def close_pairing(self):
        self.call("close")

    def answer(self, same):
        self.call("answer", same=same)

    def devices(self):
        return self.call("devices")

    def remove(self, ident):
        return self.call("remove", device=ident)

    @property
    def running(self):
        return self.call("state")["running"]

    @property
    def port(self):
        return self.call("state")["port"]

    @property
    def me(self):
        return Identity(self.folder)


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


@unittest.skipUnless(CLIP, "the example is not built")
class Pair(unittest.TestCase):
    """A desktop that shares, and a Mac. They find each other by address: no network is needed."""

    LAN = False

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.clips, got = [], cliplink.Link._got  # what the Mac has heard of

        def note(link, msg):
            self.clips.extend([msg["clip"]["id"]] if msg.get("clip") else [])
            got(link, msg)
        for name, value in (("RETRY", (0.0, 0.05, 0.1)), ("POLL", 0.02)):
            self.patch(cliplink, name, value)
        self.patch(cliplink.Link, "_got", note)
        self.desk, self.board, self.hub = Desk(), Pasteboard(), None
        self.copies, self.notices, self.asked, self.ended = [], [], [], []
        self.share = self.make_share()

    def patch(self, what, name, value):
        p = mock.patch.object(what, name, value)
        p.start()
        self.addCleanup(p.stop)

    def make_share(self, port=0):
        s = self.desk.share = Share(self, port, self.LAN)
        self.addCleanup(s.end)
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

    def unpair(self, name):
        """As `aurora-awdl clipboard unpair` does it"""
        other = Devices(self.dir / "linux" / "devices.json")
        other.remove(next(d["id"] for d in other.all() if d["name"] == name))


class PairingTests(Pair):
    def test_pair(self):
        self.assertFalse(self.share.running, "nobody may call, so nobody can")
        self.share.open_pairing()
        self.assertTrue(self.join())
        self.assertRegex(self.asked[0][2], r"^\d{6}$")
        wait_for(lambda: self.ended, "the end")
        self.assertEqual((self.asked[0][0], self.ended), ("Studio", [("Studio", "")]))
        self.assertEqual([(d["name"], d["kind"]) for d in self.share.devices()], [("Studio", "mac")])
        self.assertEqual([d["name"] for d in Devices(self.dir / "mac" / "devices.json").all()], ["desk"])
        for name in ("key.pem", "devices.json"):
            self.assertEqual((self.dir / "linux" / name).stat().st_mode & 0o777, 0o600)

    def test_no_means_no(self):
        for here, there in ((True, False), (False, True)):
            self.share.open_pairing()
            self.assertFalse(self.join(here, there))
            self.assertEqual(self.share.devices(), [])
            self.assertEqual(Devices(self.dir / "mac" / "devices.json").all(), [])

    def test_only_while_it_is_open(self):
        self.share.open_pairing()
        me, addr = Identity(self.dir / "mac"), [self.addr]
        Joiner(me, "x", "mac", addr).start()
        with self.assertRaisesRegex(ClipError, "busy"):
            Joiner(me, "y", "mac", addr).start()
        self.share.close_pairing()
        self.assertFalse(self.share.running)
        with self.assertRaises(OSError):
            Joiner(me, "x", "mac", addr).start()
        self.share.open_pairing()
        self.assertTrue(self.join())
        self.share.stop()
        self.share.start()  # there is a device now, so it can be called
        with self.assertRaises((ClipError, OSError)):
            Joiner(me, "x", "mac", [self.addr]).start()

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

    def test_the_window_ends(self):
        self.share.open_pairing(1.0)
        wait_for(lambda: self.ended, "the user to be told")
        wait_for(lambda: not self.share.running, "the end")

    def test_a_stranger_does_not_close_it(self):
        self.share.open_pairing()
        me = Identity(self.dir / "x")
        for _ in range(30):
            try:
                call([self.addr], client_context(None), "POST", "/pair/1", {"name": "n", "cert": me.pem, "commit": "0" * 64})
            except (ClipError, OSError):
                pass
        self.assertEqual(self.ended, [])
        self.assertTrue(self.share.running)

    def test_what_the_version_before_has_written(self):
        """Its certificate, made by openssl, and its list, in Python's JSON"""
        self.share.stop()
        shutil.rmtree(self.dir / "linux", ignore_errors=True)
        me, mac = Identity(self.dir / "linux"), Identity(self.dir / "mac")
        fp = me.fp
        Devices(self.dir / "linux" / "devices.json").add(mac.fp, "Studio", "mac", mac.pem)
        Devices(self.dir / "mac" / "devices.json").add(me.fp, "desk", "linux", me.pem)
        self.share.start()
        self.run_hub()
        self.assertEqual(self.share.me.fp, fp)
        self.board.copy({TEXT: b"as before"})
        wait_for(lambda: self.desk.text == "as before", "the paste")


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
        self.assertEqual((self.desk.text, self.desk[HTML], self.copies), ("from the Mac", b"<i>y</i>",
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
        self.assertEqual(self.desk[PNG], BLOB[::-1])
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
        self.link.kick()
        self.board.copy({TEXT: b"and back"})
        wait_for(lambda: self.desk.text == "and back", "the paste")

    def test_removed_here(self):
        self.share.remove(self.share.devices()[0]["id"])
        wait_for(lambda: not self.hub.known.all() and self.notices, "the other side to know")
        self.assertIn("desk no longer shares", self.notices[0])
        wait_for(lambda: not self.share.running, "the server to end")

    def test_removed_between_two_questions(self):
        """The device hears about it with the next one: after that nobody listens any more."""
        self.desk.copy(text_content("a new question"))
        wait_for(lambda: self.board.puts, "the paste")
        self.hub.stop()
        dev, ident = self.hub.known.all()[0], self.share.devices()[0]["id"]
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
        self.unpair("Studio")
        self.assertEqual(self.share.devices(), [])
        wait_for(lambda: not self.share.running, "the end", 12)
        wait_for(lambda: self.notices, "the Mac to know")

    def test_removed_by_another_program_while_one_stays(self):
        self.share.open_pairing()
        self.assertTrue(self.join(folder="mac2", name="Two"))
        self.unpair("Studio")
        self.desk.copy(text_content("copied after it was removed"))
        wait_for(lambda: self.notices, "the Mac to know")
        self.assertEqual(self.board.puts, 0)
        self.assertTrue(self.share.running)

    def test_a_forgotten_device_is_told_so(self):
        self.share.open_pairing()
        self.assertTrue(self.join(folder="mac2", name="Two"))
        dev = self.hub.known.all()[0]
        self.hub.stop()
        self.unpair("Studio")
        with self.assertRaises(ClipError) as caught:
            for _ in range(2):  # a question may have been pending
                call([self.addr], client_context(self.hub.me, dev["cert"]), "GET", "/wait?after=-1")
        self.assertEqual(caught.exception.status, 401)

    def test_the_same_text_again_from_here(self):
        """Later than any program would do it by itself: the user has copied it once more."""
        self.desk.copy(text_content("A"))
        wait_for(lambda: self.board.text == "A", "A")
        time.sleep(2.1)
        self.board.data = {TEXT: b"hunter2"}  # from a password manager: it is not told
        self.board.copy()
        time.sleep(0.2)
        self.desk.copy(text_content("A"))
        wait_for(lambda: self.board.text == "A", "it again")

    def test_an_older_copy_stays_behind(self):
        """Something from a device of another kind is on the clipboard, and is newer than the Mac's."""
        ctx = client_context(self.hub.me, self.share.me.pem)
        self.desk.copy(text_content("from an iPhone"), other=True)
        call([self.addr], ctx, "POST", "/clip", {"id": "x", "age": 30, "types": {TEXT: 5}, "data": {TEXT: "b2xkZXI="}})
        self.assertEqual((self.desk.text, self.copies), ("from an iPhone", []))

    def test_strangers_do_not_keep_it_out(self):
        """Connections that never say anything sensible, or only slowly"""
        plain = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        plain.check_hostname, plain.verify_mode = False, ssl.CERT_NONE
        socks = []
        self.addCleanup(lambda: [s.close() for s in socks])
        for i in range(90):
            s = socket.socket()
            socks.append(s)
            try:
                s.bind(("127.0.0.%d" % (2 + i // 20), 0))
                s.settimeout(2)
                s.connect(self.addr)
                if i % 20 == 0:
                    socks[-1] = s = plain.wrap_socket(s)
                s.sendall(b"G" if i % 20 == 0 else b"\x16")
            except OSError:
                pass
        self.link.kick()
        self.desk.copy(text_content("still there"))
        wait_for(lambda: self.board.text == "still there", "the paste")

    def test_nonsense(self):
        ctx = client_context(self.hub.me, self.share.me.pem)
        for method, path, body, status in (
                ("GET", "/wait?after=x", b"", 400), ("GET", "/wait?after=99999999999999999999", b"", 400), ("POST", "/clip", b"[]", 400),
                ("POST", "/clip", b"{", 400), ("POST", "/clip", b"\xff", 400), ("POST", "/clip", b'{"id": "a/b"}', 400),
                ("POST", "/clip", b'{"id": "..", "age": 0}', 400), ("PUT", "/want/x", b"x", 404), ("GET", "/", b"", 404),
                ("BREW", "/clip", b"", 404), ("POST", "/clip", b"[" * 100000, 400)):
            with request([self.addr], ctx, method, path, body) as r:
                self.assertEqual(r.status, status, (method, path, body[:20]))
        with request([self.addr], ctx, "POST", "/clip", None, {"Content-Length": "99999999"}) as r:
            self.assertEqual(r.status, 400)
        self.assertEqual(self.copies, [])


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
        self.patch(cliplink, "MAX_FILES", 1 << 20)
        self.desk.copy(files_content([self.src / "big.bin"]))
        wait_for(lambda: self.notices, "the notice")
        self.assertIn("Copied on desk: that is too much for the clipboard (over 1 MB)", self.notices[0])
        self.assertEqual(self.board.puts, 0)

    def test_moved_files_stay(self):
        self.desk.copy({**files_content([self.src / "big.bin"]), KDE_CUT: b"1"})
        time.sleep(0.3)
        self.assertEqual(self.board.puts, 0)

    @unittest.skipUnless(FUSE, "needs fusermount3")
    def test_from_the_mac(self):
        self.board.copy(files=[self.src / "folder", self.src / "big.bin"])
        wait_for(lambda: self.copies, "the news")
        self.assertEqual(self.copies, [("Studio", "2 files")])
        self.assertIn(SECRET_MIME, self.desk, "a clipboard manager does not load it")
        folder, big = paths_of(self.desk[URI_LIST])
        self.assertEqual((big.stat().st_size, big.stat().st_mtime), (len(BLOB) * 3, 1_600_000_000))
        self.assertEqual(big.read_bytes(), BLOB * 3)
        shutil.copytree(folder, self.dir / "pasted")
        self.same(self.src / "folder", self.dir / "pasted")
        with open(big, "rb") as fh:  # not from the start, and not to the end
            fh.seek(5_000_000)
            self.assertEqual(fh.read(1000), (BLOB * 3)[5_000_000:5_001_000])
        # What came from there is not told as copied here when a file manager copies it on
        self.desk.copy(files_content([big]))
        time.sleep(0.2)
        self.assertEqual(self.board.puts, 0)

    @unittest.skipUnless(FUSE, "needs fusermount3")
    def test_the_mac_goes_away(self):
        self.board.copy(files=[self.src / "big.bin", self.src / "folder" / "a.txt"])
        wait_for(lambda: self.copies, "the news")
        big, small = paths_of(self.desk[URI_LIST])
        (self.src / "folder" / "a.txt").unlink()
        with self.assertRaises(OSError):
            small.read_bytes()
        self.hub.stop()
        # It looks every 4 s whether the connection still stands, and 8 s later the Mac counts as gone
        wait_for(lambda: not self.share.devices()[0]["online"], "the end", 15)
        t0 = time.monotonic()
        with self.assertRaises(OSError):
            big.read_bytes()
        self.assertLess(time.monotonic() - t0, 2)

    @unittest.skipUnless(FUSE, "needs fusermount3")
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
            self.assertEqual(paths_of(self.desk[URI_LIST])[0].read_bytes(), BLOB * 3)
        self.assertEqual(len(failed), 1)

    def test_nothing_else_can_be_read(self):
        for bad in ("../src/big.bin", "/etc/passwd", "deep/../../big.bin", "link", "deep", "", "a.txt/x", "a\0b"):
            with self.assertRaises(FileNotFoundError):
                os.close(open_inside(self.src / "folder", bad))
        os.close(open_inside(self.src / "folder", "deep/b ü.bin"))
        self.assertIsNone(split_path("a//b"))
        self.assertNotIn("link", [f["path"] for f in list_inside(self.src / "folder")])
        self.desk.copy(files_content([self.src / "folder"]))
        ctx = client_context(self.hub.me, self.share.me.pem)
        clip = wait_for(lambda: self.clips, "the news on the Mac")[-1]
        for path, status in ((f"/clip/{clip}/file?n=0&path=a.txt", 200), (f"/clip/{clip}/file?n=0&path=../big.bin", 404),
                             (f"/clip/{clip}/file?n=1", 404), (f"/clip/{clip}/file?n=0&path=link", 404),
                             (f"/clip/{clip}/type?type=text/plain", 404), ("/clip/x/file?n=0", 404),
                             (f"/clip/{clip}/file?n=x", 400), ("/etc", 404)):
            with request([self.addr], ctx, "GET", path) as r:
                self.assertEqual(r.status, status, path)

    @unittest.skipUnless(FUSE, "needs fusermount3")
    def test_names_from_a_bad_mac(self):
        ctx = client_context(self.hub.me, self.share.me.pem)
        call([self.addr], ctx, "POST", "/clip", {"id": "x", "age": 0, "files": [
            {"name": n, "size": 1} for n in ("../up", "a/b", "..", "", "same.txt", "same.txt")]})
        self.assertEqual([p.name for p in paths_of(self.desk[URI_LIST])], ["same.txt", "same 2.txt"])
        for bad in ({}, {"id": "x", "age": "?"}, {"id": "x", "data": {TEXT: "abc"}}):
            with self.assertRaises((ClipError, OSError)):
                call([self.addr], ctx, "POST", "/clip", bad)

    @unittest.skipUnless(FUSE, "needs fusermount3")
    def test_a_stop_during_a_paste(self):
        """The mount goes first, and nobody has to wait for a Mac that does not answer."""
        with mock.patch.object(cliplink.Link, "_serve", lambda *a: None):
            self.board.copy(files=[self.src / "big.bin"])
            wait_for(lambda: self.copies, "the news")
            big, = paths_of(self.desk[URI_LIST])
            ended = []

            def paste():
                try:
                    ended.append(big.read_bytes())
                except OSError as exc:
                    ended.append(exc)
            t = threading.Thread(target=paste)
            t.start()
            time.sleep(0.3)
            t0 = time.monotonic()
            self.share.stop()
            t.join(5)
            self.assertLess(time.monotonic() - t0, 2)
            self.assertIsInstance(ended[0], OSError)
            self.assertFalse(os.path.ismount(self.dir / "mount"))

    @unittest.skipUnless(FUSE, "needs fusermount3")
    def test_the_program_ends_during_a_paste(self):
        self.board.copy(files=[self.src / "big.bin"])
        wait_for(lambda: self.copies, "the news")
        fd = os.open(paths_of(self.desk[URI_LIST])[0], os.O_RDONLY)
        self.share.p.stdin.close()
        self.assertEqual(self.share.p.wait(10), 0)
        self.assertFalse(os.path.ismount(self.dir / "mount"))
        with self.assertRaises(OSError):
            os.read(fd, 1)
        try:
            os.close(fd)
        except OSError:  # it says so once more
            pass

    def test_names_that_are_no_text(self):
        folder = self.dir / "latin"
        folder.mkdir()
        for name in (b"caf\xe9.txt", b"good.txt"):
            with open(os.path.join(os.fsencode(folder), name), "wb") as fh:
                fh.write(name)
        self.desk.copy(files_content([folder]))
        wait_for(lambda: self.board.puts, "the files")
        got = {p.name: p.read_bytes() for p in self.board.files[0].iterdir()}
        self.assertEqual(got.pop("good.txt"), b"good.txt")
        self.assertEqual(list(got.values()), [b"caf\xe9.txt"])

    def test_gnome_moves_files(self):
        uri = (self.src / "big.bin").as_uri().encode()
        self.desk.copy({URI_LIST: uri + b"\r\n", "x-special/gnome-copied-files": b"cut\n" + uri})
        self.desk.copy({PNG: b"next"})
        wait_for(lambda: self.board.puts, "what was copied after it")
        self.assertEqual((self.board.puts, self.board.data), (1, {PNG: b"next"}))


NETWORK = """
ip link set lo up
ip link add lan0 type veth peer name lan1
for i in lan0 lan1; do echo 0 > /proc/sys/net/ipv6/conf/$i/accept_dad; ip link set $i up; done
ip addr add 10.9.0.1/24 dev lan0
ip route add default via 10.9.0.2 dev lan0
exec "$0" -m unittest tests.test_mac_clip.InNetwork
"""


class NetworkTests(unittest.TestCase):
    def test_in_a_network_of_its_own(self):
        if not CLIP or not shutil.which("ip") or \
                subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode:
            self.skipTest("needs the example, unshare and ip")
        res = subprocess.run(["unshare", "-rn", "sh", "-ec", NETWORK, sys.executable], cwd=ROOT, capture_output=True,
                             text=True, timeout=60, env={**os.environ, "AURORA_TEST_NETWORK": "1"})
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


@unittest.skipUnless(os.environ.get("AURORA_TEST_NETWORK"), "run by NetworkTests")
class InNetwork(Pair):
    LAN = True

    def test_found(self):
        self.assertEqual(cliplink.discover(seconds=0.3), [])
        self.share.open_pairing()
        found = wait_for(lambda: cliplink.discover(seconds=0.5), "the desktop")
        self.assertEqual([(f.name, f.pairing, f.ident) for f in found], [("desk", True, self.share.me.fp[:16])])
        self.assertEqual(found[0].addrs[0], ("10.9.0.1", self.share.port))
        self.assertEqual((found[0].addrs[1][0][:4], found[0].addrs[1][2][:3]), ("fe80", "lan"))
        for addr in found[0].addrs:
            with request([addr], client_context(None), "GET", "/wait") as r:
                self.assertEqual(r.status, 401)
        j = Joiner(Identity(self.dir / "mac"), "Studio", "mac", found[0].addrs)
        j.start()
        self.share.answer(True)
        self.assertTrue(j.confirm(True, Devices(self.dir / "mac" / "devices.json")))
        wait_for(lambda: [f.name for f in cliplink.discover(seconds=0.5)] == [""], "the name to be gone")
        self.share.stop()
        self.assertEqual(cliplink.discover(seconds=0.5), [])
        self.share = self.make_share()  # it moves: another port
        self.hub = cliplink.ClipHub(self.dir / "mac", self.board, self.dir / "cache")
        threading.Thread(target=self.hub.run, daemon=True).start()
        self.addCleanup(self.hub.stop)
        wait_for(lambda: self.hub.links and self.link.online, "it to be found again", 15)
        self.board.copy({TEXT: b"over the network"})
        wait_for(lambda: self.desk.text == "over the network", "the paste")


if __name__ == "__main__":
    unittest.main()
