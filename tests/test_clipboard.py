# SPDX-License-Identifier: GPL-2.0-only
"""The clipboard service of a session: settings, the desktop going away, and its two callers."""

import json
from pathlib import Path
import tempfile
import threading
import unittest

from aurora_awdl.appleclip import AppleClipboard
from aurora_awdl.ble import HANDOFF_TLV_TYPE, ContinuityFrame
from aurora_awdl.clipboard import ClipboardService, Settings
from aurora_awdl.clipdata import GNOME_FILES, URI_LIST, files_content, paths_of
from aurora_awdl.clippair import Devices, Identity, Joiner, call, client_context
from aurora_awdl.clipshare import ClipShare
from aurora_awdl.engine import Engine
from tests.test_appleclip import MAC, FakeClip, FakeDevice, identity_files, text_pb
from tests.test_clip import WithKwin
from tests.test_robust import wait_for


class Desk(FakeClip):
    """A desktop's clipboard that can be there or not."""

    def __init__(self):
        super().__init__()
        self.there, self.connected, self.why = True, False, ""
        self.on_change = self.on_lost = None

    def start(self):
        self.connected, self.why = self.there, "" if self.there else "No desktop"
        return self.there

    def stop(self):
        self.connected = False


class ServiceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.desk, self.mac = Desk(), FakeDevice("Studio", text_pb("from the Mac"))
        self.copies, self.notices, self.states = [], [], []

    def service(self, desk=None):
        desk = desk or self.desk
        apple = AppleClipboard(self.dir / "config" / "apple", desk, self.dir / "cache", finder=lambda: [MAC],
                               connect=self.mac.connect)
        s = ClipboardService(on_copy=lambda *a: self.copies.append(a), on_notice=self.notices.append,
                             on_state=lambda: self.states.append(s.state()), config=self.dir / "config",
                             cache=self.dir / "cache", runtime=self.dir / "run", clip=desk, apple=apple,
                             share=ClipShare(self.dir / "config" / "paired", desk, self.dir / "run" / "pasted", port=0,
                                             where=lambda: None))
        self.addCleanup(s.stop)
        return s

    def test_import_switch_forget(self):
        s = self.service()
        s.start()
        wait_for(lambda: s.connected and self.states, "the clipboard")
        self.assertEqual((s.state()["status"], s.state()["apple"]), ("No devices yet", False))
        got = []
        s.import_identity(self.dir, lambda *a: got.append(a))
        wait_for(lambda: got, "the answer")
        self.assertEqual(got[0][0], "")
        self.assertIn("not found", got[0][1])
        identity_files(self.dir / "from-mac")
        s.import_identity(self.dir / "from-mac", lambda *a: got.append(a))
        wait_for(lambda: self.copies, "the first copy")
        self.assertEqual((got[1], self.copies, self.desk.text), (("text", ""), [("Studio", "text")], "from the Mac"))
        self.assertEqual([d["name"] for d in s.state()["devices"]], ["Studio"])
        s.set_on(False)
        wait_for(lambda: self.mac.open == 0 and not s.apple.running, "it to end")
        self.assertEqual(s.state()["status"], "Off")
        self.assertFalse(Settings(self.dir / "config" / "settings.json")["on"], "it stays off")
        s.set_on(True)
        wait_for(lambda: s.apple.running, "it to run again")
        s.forget_identity()
        wait_for(lambda: not s.state()["apple"] and not s.apple.running, "the end")
        self.assertEqual(list((self.dir / "config" / "apple").iterdir()), [])

    def test_pair_a_mac(self):
        asked, ended = [], []
        s = self.service()
        s.share.on_pair, s.on_pair_end = (lambda *a: asked.append(a)), (lambda *a: ended.append(a))
        s.start()
        s.set_on(False)
        s.open_pairing()  # turns it on
        wait_for(lambda: s.share.running and s.share.pairing.open, "the window")
        self.assertTrue(s.state()["on"])
        addr, known = [("127.0.0.1", s.share.port)], Devices(self.dir / "devices.json")
        join = Joiner(Identity(self.dir / "mac"), "Studio", "mac", addr)
        code = join.start()
        self.assertEqual(asked, [("Studio", "mac", code)])
        s.pair_answer(True)
        self.assertTrue(join.confirm(True, known))
        wait_for(lambda: ended, "the end")
        self.assertEqual((ended, s.state()["status"]), ([("Studio", "")], "No device in reach"))
        ctx = client_context(join.me, known.all()[0]["cert"])
        seq = call(addr, ctx, "GET", "/wait?after=-1")["seq"]
        self.assertEqual(s.state()["status"], "With Studio")
        self.assertEqual([(d["name"], d["online"]) for d in s.state()["paired"]], [("Studio", True)])
        self.desk.content, self.desk.serial = {"text/plain": b"from here"}, 99
        self.desk.on_change(self.desk.selection())
        news = call(addr, ctx, "GET", f"/wait?after={seq}")
        self.assertEqual(list(news["clip"]["types"]), ["text/plain"])
        call(addr, ctx, "POST", "/clip", {"id": "1", "age": 0, "types": {"text/plain": 1}, "data": {"text/plain": "eA=="}})
        self.assertEqual((self.desk.text, self.copies), ("x", [("Studio", "text")]))
        s.set_on(False)
        wait_for(lambda: not s.share.running, "the end")
        self.assertEqual((s.state()["status"], len(s.state()["paired"])), ("Off", 1))
        s.remove_device(s.state()["paired"][0]["id"])
        wait_for(lambda: not s.state()["paired"], "it to be gone")

    def test_pairing_without_a_desktop(self):
        ended = []
        self.desk.there = False
        s = self.service()
        s.on_pair_end = lambda *a: ended.append(a)
        s.start()
        s.open_pairing()
        wait_for(lambda: ended, "the answer")
        self.assertEqual(ended, [("", "No desktop")])

    def test_the_desktop_goes_and_comes(self):
        identity_files(self.dir / "config" / "apple")
        self.desk.there = False
        s = self.service()
        s.start()
        wait_for(lambda: s.state()["error"] == "No desktop", "the error")
        self.assertFalse(s.copy_text("x"))
        self.desk.there = True
        wait_for(lambda: s.apple.running, "the second try", 5)
        self.assertEqual(s.state()["error"], "")
        self.desk.connected = False
        self.desk.on_lost()
        wait_for(lambda: not s.apple.running and s.state()["error"], "the end")
        wait_for(lambda: s.apple.running and not s.state()["error"], "it to be back", 5)
        self.assertTrue(s.copy_text("y"))

    def test_only_one(self):
        a, b = self.service(), self.service(Desk())
        a.start()
        wait_for(lambda: a.connected and self.desk.connected, "the first")
        b.start()
        wait_for(lambda: "Already" in b.state()["error"], "the second to stand back")
        self.assertFalse(b.clip.connected)
        a.stop()
        wait_for(lambda: b.connected and b.clip.connected, "the second to take over", 8)

    def test_what_we_put_there_is_newer(self):
        """A file that has just arrived is not replaced by what a Mac had all along."""
        identity_files(self.dir / "config" / "apple")
        s = self.service()
        self.mac.error = OSError("asleep")
        s.start()
        wait_for(lambda: s.connected and self.desk.connected, "the clipboard")
        s.copy_text("just arrived")
        self.mac.error = None
        s.hint()
        s.stop()
        self.assertEqual(self.desk.text, "just arrived")

    def test_settings(self):
        path = self.dir / "s.json"
        for bad in ("", "[]", "{", '{"on": "yes"}'):
            path.write_text(bad)
            self.assertIs(Settings(path)["on"], True)
        s = Settings(path)
        s["on"] = False
        self.assertEqual(json.loads(path.read_text()), {"on": False})

    def test_received_files(self):
        note, photo, odd = self.dir / "Note.txt", self.dir / "a b.jpg", self.dir / "Broken.txt"
        note.write_text("héllo")
        photo.write_bytes(b"\xff\xd8\xff")
        odd.write_bytes(b"\xff\xfe\x00")
        got = files_content([note], text=True)
        self.assertEqual((got["text/plain"], paths_of(got[URI_LIST])), ("héllo".encode(), [note]))
        self.assertNotIn("text/plain", files_content([note]))
        self.assertNotIn("text/plain", files_content([odd], text=True))
        self.assertEqual(set(files_content([photo, note], text=True)), {URI_LIST, GNOME_FILES})
        got = files_content([photo], text=True)
        self.assertEqual(got["image/jpeg"](), b"\xff\xd8\xff")
        self.assertIn("image/png", got)


class DesktopTests(WithKwin):
    def test_kwin_restarts(self):
        """The compositor crashed; the one after it has a clipboard as well."""
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            s = ClipboardService(config=d / "config", cache=d / "cache", runtime=d / "run")
            self.addCleanup(s.stop)
            s.start()
            wait_for(lambda: s.connected, "the clipboard")
            wait_for(lambda: s.copy_text("before"), "a copy")
            other = self.client()
            wait_for(lambda: other.read_text(other.selection()) == "before", "the paste")
            other.stop()
            threads = threading.active_count()
            self.end_kwin()
            wait_for(lambda: s.state()["error"], "it to notice")
            self.start_kwin()
            wait_for(lambda: s.copy_text("after"), "it to be back", 15)
            other = self.client()
            wait_for(lambda: other.read_text(other.selection()) == "after", "the paste")
            other.stop()
            wait_for(lambda: threading.active_count() <= threads, "no thread of the first connection")


class HintTests(unittest.TestCase):
    def test_once_for_each_copy(self):
        got = []
        heard = type("E", (), {"_heard_copy": Engine._heard_copy, "_copies_heard": {},
                               "_emit": lambda self, kind, _p: got.append(kind)})()

        def frame(flags, seq, tlv=HANDOFF_TLV_TYPE):
            return ContinuityFrame(tlv, bytes([flags, seq, 0, 7]) + bytes(10))
        for f in (frame(8, 1), frame(8, 1), frame(0, 2), frame(8, 1, tlv=0x10), frame(8, 3), frame(8, 1)):
            heard._heard_copy(f)
        self.assertEqual(got, ["copy-nearby"] * 2)
        for i in range(200):
            heard._heard_copy(frame(8, i))
        self.assertLessEqual(len(heard._copies_heard), 64)


if __name__ == "__main__":
    unittest.main()
