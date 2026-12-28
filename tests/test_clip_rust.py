# SPDX-License-Identifier: GPL-2.0-only
"""The shared clipboard of the service in Rust with the helper of a Mac, as it is installed on Macs: what
tests/test_clipshare.py does with the Python version, and what that one got wrong."""

import base64
import itertools
import json
import os
from pathlib import Path
import queue
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from aurora_awdl import clipfs, cliplink
from aurora_awdl.clipcopy import PNG, TEXT, ClipError
from aurora_awdl.clipdata import URI_LIST, files_content, paths_of
from aurora_awdl.clippair import Devices, Identity, Joiner, call, client_context, request
from aurora_awdl.wlclip import text_content
from tests import test_clipshare as S
from tests.test_robust import wait_for
from tests.test_same import PROBE

ROOT = Path(__file__).resolve().parent.parent
CLIP = PROBE and Path(PROBE).with_name("clip")


class Raw(bytes):
    """In the Python version a picture is had by a call."""

    def __call__(self):
        return self


class Desk:
    """The clipboard, and the user in front of it: they are in the other process."""

    def __init__(self):
        self.share = None

    @property
    def content(self):
        return self

    def __contains__(self, mime):
        return mime in self.share.call("types")

    def __getitem__(self, mime):
        raw = self.share.call("read", mime=mime)
        if raw is None:
            raise KeyError(mime)
        return Raw(base64.b64decode(raw))

    def copy(self, content, **how):
        content = {m: base64.b64encode(raw() if callable(raw) else raw).decode() for m, raw in content.items()}
        self.share.call("copy", content=content, **how)

    @property
    def text(self):
        return self["text/plain;charset=utf-8"].decode() if "text/plain;charset=utf-8" in self else None


class Share:
    """What tests/test_clipshare.py uses of a ClipShare"""

    def __init__(self, test, port, lan=False):
        self.test, self.folder, self.ids, self.waiting = test, test.dir / "linux", itertools.count(), {}
        args = {"folder": str(self.folder), "mount": str(test.dir / "mount"), "port": port, "lan": lan}
        self.p = subprocess.Popen([str(CLIP), json.dumps(args)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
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

    @property
    def _news(self):
        return SimpleNamespace(id=wait_for(lambda: self.test.clips, "the news on the Mac")[-1])

    @property
    def _server(self):
        return SimpleNamespace(hang_up=self.test.link.kick)

    @property
    def _peers(self):
        return {d["id"]: SimpleNamespace(wants=[], waiting=False) for d in self.devices()}


@unittest.skipUnless(CLIP and CLIP.exists(), "the example is not built")
class Pair(S.Pair):
    LAN = False

    def setUp(self):
        self.clips, got = [], cliplink.Link._got

        def note(link, msg):
            self.clips.extend([msg["clip"]["id"]] if msg.get("clip") else [])
            got(link, msg)
        patch = mock.patch.object(cliplink.Link, "_got", note)
        patch.start()
        self.addCleanup(patch.stop)
        desk = mock.patch.object(S, "Desk", Desk)
        with desk:
            super().setUp()

    def make_share(self, port=0):
        s = self.desk.share = Share(self, port, self.LAN)
        self.addCleanup(s.end)
        s.start()
        return s

    def unpair(self, name):
        """As `aurora-awdl clipboard unpair` does it"""
        other = Devices(self.dir / "linux" / "devices.json")
        other.remove(next(d["id"] for d in other.all() if d["name"] == name))


class PairingTests(Pair, S.PairingTests):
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

    def test_what_python_has_written(self):
        """The certificate and the list of the version before are read, and the other way round."""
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


class CopyTests(Pair, S.CopyTests):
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


class FileTests(Pair, S.FileTests):
    @unittest.skipUnless(clipfs.available(), "needs fusermount3")
    def test_the_mac_goes_away(self):
        self.board.copy(files=[self.src / "big.bin", self.src / "folder" / "a.txt"])
        wait_for(lambda: self.copies, "the news")
        big, small = paths_of(self.desk.content[URI_LIST])
        (self.src / "folder" / "a.txt").unlink()
        with self.assertRaises(OSError):
            small.read_bytes()
        self.hub.stop()
        wait_for(lambda: not self.share.devices()[0]["online"], "the end", 12)
        t0 = time.monotonic()
        with self.assertRaises(OSError):
            big.read_bytes()
        self.assertLess(time.monotonic() - t0, 2)

    @unittest.skipUnless(clipfs.available(), "needs fusermount3")
    def test_a_stop_during_a_paste(self):
        """The mount goes first, and nobody has to wait for a Mac that does not answer."""
        with mock.patch.object(cliplink.Link, "_serve", lambda *a: None):
            self.board.copy(files=[self.src / "big.bin"])
            wait_for(lambda: self.copies, "the news")
            big, = paths_of(self.desk.content[URI_LIST])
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

    @unittest.skipUnless(clipfs.available(), "needs fusermount3")
    def test_the_program_ends_during_a_paste(self):
        self.board.copy(files=[self.src / "big.bin"])
        wait_for(lambda: self.copies, "the news")
        fd = os.open(paths_of(self.desk.content[URI_LIST])[0], os.O_RDONLY)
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


class NetworkTests(unittest.TestCase):
    def test_in_a_network_of_its_own(self):
        if not CLIP or not CLIP.exists() or not shutil.which("ip") or \
                subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode:
            self.skipTest("needs the example, unshare and ip")
        script = S.NETWORK.replace("tests.test_clipshare.InNetwork", "tests.test_clip_rust.InNetwork")
        res = subprocess.run(["unshare", "-rn", "sh", "-ec", script, sys.executable], cwd=ROOT, capture_output=True,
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
