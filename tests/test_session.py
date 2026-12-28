# SPDX-License-Identifier: GPL-2.0-only
"""The session helper of the interface: its messages, and that it ends with its input."""

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from aurora_awdl.session import Session, local_path

ROOT = Path(__file__).resolve().parent.parent


class Clip:
    def __init__(self, **told):
        self.told, self.did, self.connected = told, [], True

    def state(self):
        return {"on": True, "error": "", "status": "On", "apple": "", "paired": [], "devices": 3}

    def __getattr__(self, name):
        return lambda *args, **kw: self.did.append((name, *args))


class Display:
    """A second display that takes `delay` to start, and fails with `error`."""
    delay, error, made = 0.0, "", []

    def __init__(self, on_end=None, **_kw):
        self.on_end, self.stopped = on_end, False
        self.hub = SimpleNamespace(over=False, active_backend="portal")
        self.made.append(self)

    def start(self):
        time.sleep(self.delay)
        if self.error:
            raise RuntimeError(self.error)
        return ["http://[fe80::1]:7000/?k=1"]

    def stop(self):
        self.stopped = True


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.out = io.StringIO()
        self.display = type("D", (Display,), {"made": []})
        self.s = Session(self.out, Clip, self.display)

    def said(self, kind):
        return [m for m in map(json.loads, self.out.getvalue().splitlines()) if m["t"] == kind]

    def wait(self, pred):
        end = time.monotonic() + 3
        while not pred():
            self.assertLess(time.monotonic(), end, self.out.getvalue())
            time.sleep(0.005)

    def states(self):
        return [m["state"] for m in self.said("display")]

    def test_what_it_is_told(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "a é.txt")
            f.write_text("a")
            msgs = [{"do": "hint"}, {"do": "copy", "text": "x"}, {"do": "copy", "paths": [str(f), d, d + "/gone"]},
                    {"do": "clip", "on": False}, {"do": "pair_open"}, {"do": "pair_answer", "yes": True},
                    {"do": "pair_close"}, {"do": "unpair", "id": "7"}, {"do": "forget"}, {"do": "what?"},
                    {"do": "import", "url": f.as_uri()}]
            with self.assertLogs("aurora-awdl-session", "WARNING"):
                self.s.feed(["not json\n", "[1]\n", *(json.dumps(m) + "\n" for m in msgs)])
            self.assertEqual(self.s.clip.did[:9], [
                ("hint",), ("copy_text", "x"), ("copy_files", [f]), ("set_on", False), ("open_pairing",),
                ("pair_answer", True), ("close_pairing",), ("remove_device", "7"), ("forget_identity",)])
            name, path, done = self.s.clip.did[9]
            self.assertEqual((name, path), ("import_identity", f))
            done("ok", "")
        self.assertEqual(self.said("imported"), [{"t": "imported", "what": "ok", "why": ""}])

    def test_one_bad_request_is_not_the_end(self):
        self.s.clip.hint = lambda: 1 / 0
        with self.assertLogs("aurora-awdl-session", "ERROR"):
            self.s.feed(['{"do":"hint"}\n', '{"do":"pair_open"}\n'])
        self.assertEqual(self.s.clip.did, [("open_pairing",)])

    def test_what_it_tells(self):
        self.s.start()
        told = self.s.clip.told
        told["on_copy"]("Ann’s iPhone", "a picture")
        told["on_notice"]("line\nline")
        told["on_pair"]("Mac", "mac", "123 456")
        told["on_pair_end"]("Mac", "")
        lines = [json.loads(x) for x in self.out.getvalue().splitlines()]
        self.assertEqual(lines, [
            {"t": "clip", "connected": True, "on": True, "error": "", "status": "On", "apple": "", "paired": []},
            {"t": "copied", "who": "Ann’s iPhone", "what": "a picture"}, {"t": "notice", "text": "line\nline"},
            {"t": "pair", "name": "Mac", "digits": "123 456"}, {"t": "pair_end", "name": "Mac", "why": ""}])

    def test_display_on_and_off(self):
        self.s.set_display(True)
        self.wait(lambda: self.states() == ["starting", "on"])
        self.assertEqual(self.said("display")[-1]["url"], "http://[fe80::1]:7000/?k=1")
        self.s.set_display(False)
        self.wait(lambda: self.display.made[0].stopped)
        self.assertEqual(self.states(), ["starting", "on", "off"])

    def test_display_ends_by_itself(self):
        self.s.set_display(True)
        self.wait(lambda: "on" in self.states())
        self.display.made[0].on_end()
        self.wait(lambda: self.states()[-1] == "off" and self.display.made[0].stopped)

    def test_display_not_wanted_any_more(self):
        self.display.delay = 0.1
        for on in (True, False, True):
            self.s.set_display(on)
        self.wait(lambda: self.states()[-1] == "on")
        self.wait(lambda: self.display.made[0].stopped)
        self.assertEqual((self.states(), self.display.made[1].stopped), (["starting", "off", "starting", "on"], False))

    def test_display_fails(self):
        self.display.error = "no portal"
        self.s.set_display(True)
        self.wait(lambda: self.states()[-1] == "off")
        self.assertEqual((self.said("display")[-1]["error"], self.display.made[0].stopped), ("no portal", True))

    def test_addresses(self):
        self.assertEqual(local_path("file:///a%20b/%C3%A9"), Path("/a b/é"))
        self.assertEqual(local_path("/a%20b"), Path("/a%20b"))


@unittest.skipUnless(shutil.which("dbus-run-session"), "dbus-run-session not installed")
class ProgramTests(unittest.TestCase):
    def test_it_ends_with_its_input(self):
        try:
            from gi.repository import GLib  # noqa: F401
        except ImportError:
            self.skipTest("PyGObject not installed")
        with tempfile.TemporaryDirectory() as home:
            env = {k: v for k, v in os.environ.items() if k not in ("WAYLAND_DISPLAY", "DISPLAY")}
            env.update(HOME=home, **{f"XDG_{k}": home for k in ("RUNTIME_DIR", "CONFIG_HOME", "CACHE_HOME")})
            p = subprocess.Popen(["dbus-run-session", "--", sys.executable, "-m", "aurora_awdl.session"], cwd=ROOT,
                                 env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            guard = threading.Timer(20, p.kill)
            guard.start()
            first = json.loads(p.stdout.readline())
            self.assertEqual((first["t"], first["paired"]), ("clip", []))
            p.stdin.write('{"do":"clip","on":false}\n')
            p.stdin.flush()
            while json.loads(p.stdout.readline())["on"]:
                pass  # that there is no desktop here may come first
            start = time.monotonic()
            p.stdin.close()
            self.assertEqual(p.wait(), 0)
            guard.cancel()
            p.stdout.close()
            self.assertLess(time.monotonic() - start, 3)
