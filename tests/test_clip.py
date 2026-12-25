# SPDX-License-Identifier: GPL-2.0-only
"""The Wayland clipboard client in a KWin of its own. The clipboard of the session that the tests are
started from is not touched."""

import hashlib
import os
from pathlib import Path
import random
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from aurora_awdl.wlclip import SECRET_MIME, WaylandClipboard, text_content
from tests.test_robust import wait_for


@unittest.skipUnless(shutil.which("kwin_wayland") and shutil.which("dbus-run-session"), "needs KWin")
class WithKwin(unittest.TestCase):
    """A compositor of our own."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        run = Path(cls.tmp.name) / "run"
        run.mkdir(mode=0o700)
        env = {k: v for k, v in os.environ.items() if k not in ("WAYLAND_DISPLAY", "DISPLAY", "DBUS_SESSION_BUS_ADDRESS")}
        env.update(XDG_RUNTIME_DIR=str(run), HOME=cls.tmp.name, KWIN_COMPOSE="Q", QT_LOGGING_RULES="*=false",
                   XDG_CONFIG_HOME=str(run / "config"), XDG_CACHE_HOME=str(run / "cache"))
        cls.log = open(run / "kwin.log", "wb")
        cls.addClassCleanup(cls.log.close)
        cls.socket = run / "clip-test"
        cls.env = env
        cls.start_kwin()
        cls.addClassCleanup(cls.end_kwin)
        p = mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": str(cls.socket)})
        p.start()
        cls.addClassCleanup(p.stop)

    @classmethod
    def start_kwin(cls):
        cls.kwin = subprocess.Popen(["dbus-run-session", "--", "kwin_wayland", "--virtual", "--no-lockscreen",
                                     "--socket", "clip-test"], env=cls.env, stdout=cls.log, stderr=cls.log,
                                    start_new_session=True)
        try:
            wait_for(cls.socket.exists, "KWin", 15)
        except AssertionError:
            cls.end_kwin()
            raise unittest.SkipTest("KWin does not start here: " + Path(cls.log.name).read_text(errors="replace")[-300:])

    @classmethod
    def end_kwin(cls):
        for sig in (signal.SIGTERM, signal.SIGKILL):  # the whole group: the bus does not end what it ran
            try:
                os.killpg(cls.kwin.pid, sig)
            except ProcessLookupError:
                break
            time.sleep(0.5)
        cls.kwin.wait()
        cls.socket.unlink(missing_ok=True)

    def client(self, **kw):
        c = WaylandClipboard(**kw)
        self.assertTrue(c.start())
        self.addCleanup(c.stop)
        return c


class WaylandTests(WithKwin):
    def test_text_goes_over(self):
        seen = []
        a, b = self.client(), self.client(on_change=seen.append)
        token = a.offer_text("héllo 🚀")
        wait_for(lambda: b.selection().token == token, "the offer")
        self.assertEqual(b.read_text(b.selection()), "héllo 🚀")
        wait_for(lambda: seen and seen[-1].token == token, "the report")
        self.assertFalse(b.is_secret(b.selection()))
        self.assertIsNone(b.read(b.selection(), "image/png"))
        # and back
        token = b.offer_text("reply")
        wait_for(lambda: a.selection().token == token, "the reply")
        self.assertEqual(a.read_text(a.selection()), "reply")

    def test_large_and_made_when_asked_for(self):
        a, b = self.client(), self.client()
        blob = random.Random(1).randbytes(30_000_000)
        made = []
        token = a.offer({"image/png": lambda: (made.append(1), blob)[1], "x/fails": lambda: 1 // 0})
        wait_for(lambda: b.selection().token == token, "the offer")
        time.sleep(0.2)
        self.assertEqual(made, [])
        self.assertEqual(hashlib.sha256(b.read(b.selection(), "image/png")).digest(), hashlib.sha256(blob).digest())
        self.assertIsNone(b.read(b.selection(), "image/png", limit=1000))
        self.assertEqual(b.read(b.selection(), "x/fails"), b"")

    def test_replaced_and_gone(self):
        gone = []
        a, b = self.client(), self.client()
        a.offer_text("one", on_gone=lambda: gone.append(1))
        first = wait_for(lambda: b.selection() if b.selection().mimes else None, "the offer")
        old = b.selection()
        token = b.offer_text("two")
        wait_for(lambda: gone and a.selection().token == token, "the end of the first")
        self.assertIsNone(b.read(old, "text/plain"))
        self.assertTrue(first.mimes)
        b.stop()
        wait_for(lambda: not a.selection().mimes, "an empty clipboard")

    def test_password(self):
        a, b = self.client(), self.client()
        token = a.offer({**text_content("pw"), SECRET_MIME: b"secret"})
        wait_for(lambda: b.selection().token == token, "the offer")
        self.assertTrue(b.is_secret(b.selection()))

    def test_many_changes(self):
        a, b = self.client(), self.client()
        for i in range(300):
            token = a.offer_text(f"n{i}")
        wait_for(lambda: b.selection().token == token, "the last one")
        self.assertEqual(b.read_text(b.selection()), "n299")
        self.assertLess(len(b._offers), 5)
        wait_for(lambda: len(a._sources) == 1, "the old ones to end")

    def test_no_session(self):
        with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": "/nowhere"}):
            c = WaylandClipboard()
            self.assertFalse(c.start())
            c.stop()


if __name__ == "__main__":
    unittest.main()
