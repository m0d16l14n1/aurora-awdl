# SPDX-License-Identifier: GPL-2.0-only
"""The real window, on a display that only exists in memory, against a made-up service.

Like test_service the module runs itself again, here with a display (gtk4-broadwayd), a session bus and
a home of its own. Skipped where GTK 4, libadwaita or gtk4-broadwayd are missing.

    python3 -m unittest tests.test_window
"""

import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
INSIDE = os.environ.get("AWDL_TEST_WINDOW") == "1"


def _missing() -> str:
    for tool in ("gtk4-broadwayd", "dbus-run-session"):
        if not shutil.which(tool):
            return f"{tool} not installed"
    try:
        import gi
        gi.require_version("Adw", "1")
        from gi.repository import Adw  # noqa: F401
    except (ImportError, ValueError):
        return "libadwaita not installed"
    return ""


@unittest.skipIf(INSIDE, "this is the run inside")
class InDisplay(unittest.TestCase):
    def test_window(self):
        why = _missing()
        if why:
            self.skipTest(why)
        with tempfile.TemporaryDirectory(prefix="awdl-window-") as d:
            env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY") and
                   not k.startswith("XDG_")}
            env.update(HOME=d, XDG_RUNTIME_DIR=d, AWDL_TEST_WINDOW="1", AURORA_AWDL_BUS="session", AURORA_AWDL_TRAY="0",
                       GDK_BACKEND="broadway", BROADWAY_DISPLAY=":7", GSK_RENDERER="cairo", GTK_A11Y="none",
                       GDK_DEBUG="no-portals")
            display = subprocess.Popen(["gtk4-broadwayd", "--unixsocket", f"{d}/web", ":7"], env=env,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                end = time.monotonic() + 5
                while not list(Path(d).glob("broadway*.socket")) and time.monotonic() < end:
                    time.sleep(0.02)
                res = subprocess.run(["dbus-run-session", "--", sys.executable, "-W", "ignore", "-m", "unittest", "-v",
                                      "tests.test_window"], env=env, cwd=ROOT, capture_output=True, text=True, timeout=120)
            finally:
                display.terminate()
                display.wait(5)
        self.assertEqual(res.returncode, 0, f"\n{res.stdout[-3000:]}\n{res.stderr[-6000:]}")


class FakeService:
    """Stands in for gtk_app.Backend."""

    present = True
    state = {"available": True, "wanted": True, "enabled": True, "status": "on", "receive_mode": "contacts",
             "lasting_mode": "contacts", "receiving": True, "remaining": -1, "until": 0, "name": "Air", "trusted_count": 0}
    peers = [{"id": "a1", "name": "iPhone", "model": "iPhone17,1", "kind": "phone", "resolved": True},
             {"id": "b2", "name": "iPhone", "model": "iPhone15,2", "kind": "phone", "resolved": True}]

    def __init__(self, on_signal):
        self.on_signal, self.proxy = on_signal, mock.Mock()
        self.calls, self.got, self.error = [], [], None

    def call(self, method, args=None, done=None, fdlist=None):
        from gi.repository import GLib
        args = args.unpack() if args is not None else ()
        if method != "Browse":
            self.calls.append((method, *args))
        out = None
        if method == "SendFiles":
            from aurora_awdl.outbox import Outbox
            channel = socket.socket(fileno=fdlist.get(args[1]))
            self.calls[-1] = (method, args[0])

            def answer():
                box = Outbox(Path(os.environ["HOME"]))
                with channel:
                    box.fill(channel)
                self.got.append({p.name: p.read_bytes() for p in box.paths})
                box.close()
                finish((f"t{len(self.got)}",))
        else:
            if method == "SendText":
                out = (f"text{len(self.calls)}",)

            def answer():
                finish(out)

        def finish(result):
            if done is not None:
                done(None, self.error) if self.error else done(result, None)
        GLib.timeout_add(50, lambda: (answer(), False)[1])

    def call_sync(self, method, args=None):
        from aurora_awdl.daemon import to_variant_dict
        return {"GetState": (to_variant_dict(self.state),), "GetPeers": ([to_variant_dict(p) for p in self.peers],)
                }.get(method, ([],))


@unittest.skipUnless(INSIDE, "runs inside its own display")
class WindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from gi.repository import Gio
        from aurora_awdl import gtk_app
        fake = mock.patch.object(gtk_app, "Backend", FakeService)
        fake.start()
        cls.addClassCleanup(fake.stop)
        cls.app = gtk_app.AwdlApp()
        cls.app.set_flags(cls.app.get_flags() | Gio.ApplicationFlags.NON_UNIQUE)
        cls.app.register(None)
        cls.app.show_window()
        cls.win, cls.service = cls.app.win, cls.app.backend
        cls.told = []
        cls.app.send_notification = lambda key, n: cls.told.append(key)

    @classmethod
    def tearDownClass(cls):
        cls.win.destroy()

    def setUp(self):
        self.pump()
        self.service.calls.clear()
        self.service.got.clear()
        self.service.error = None
        self.told.clear()
        self.app.refresh()  # it knows of no transfers: the ones of the test before go
        self.assertEqual((self.win.sent, self.win.transfer_rows), ({}, {}))

    def pump(self, until=lambda: False, seconds=0.1):
        from gi.repository import GLib
        end = time.monotonic() + seconds
        while time.monotonic() < end and not until():
            while GLib.MainContext.default().pending():
                GLib.MainContext.default().iteration(False)
            time.sleep(0.005)

    def wait(self, until, what):
        self.pump(until, 5)
        self.assertTrue(until(), f"timeout waiting for {what}: {self.service.calls}, {self.win.sent}")

    def transfer(self, tid, state, peer_id="a1", **more):
        from gi.repository import GLib
        from aurora_awdl.daemon import to_variant_dict
        t = {"id": tid, "direction": "out", "peer": "iPhone", "peer_id": peer_id, "files": ["a.txt"], "state": state, **more}
        self.app.on_signal("TransferChanged", GLib.Variant("(a{sv})", (to_variant_dict(t),)))

    def buttons(self, tid):
        out, child = {}, self.win.transfer_rows[tid].buttons.get_first_child()
        while child is not None:
            out[child.get_label() or child.get_tooltip_text()] = child
            child = child.get_next_sibling()
        return out

    def test_receiving_choices(self):
        for i in (3, 2, 0):
            self.win.mode_row.set_selected(i)
        self.assertEqual(self.service.calls, [("SetReceiveMode", "everyone", 0), ("SetReceiveMode", "everyone", 600),
                                              ("SetReceiveMode", "off", 0)])

    def test_power(self):
        """What was asked for is what the switch shows, and it can be taken back at any time."""
        on = self.service.state
        for change, title, switch, button in (
                ({"status": "starting", "enabled": False}, "Starting AWDL…", True, None),
                ({"status": "error", "enabled": False, "detail": "AWDL did not start: busy"}, "AWDL Didn’t Start", True, "Try Now"),
                ({"status": "off", "enabled": False, "wanted": False}, "AWDL Is Off", False, "Turn On")):
            self.win.apply_state({**on, **change})
            self.assertEqual((self.win.status.get_title(), self.win.power.get_active(), self.win.power.get_sensitive(),
                              self.win.status_button.get_label() if self.win.status_button.get_visible() else None),
                             (title, switch, True, button))
        self.assertEqual(self.service.calls, [])
        self.win.apply_state({**on, "status": "starting", "enabled": False})
        self.win.power.set_active(False)
        self.assertEqual(self.service.calls, [("SetEnabled", False)])

    def test_try_again(self):
        from gi.repository import Gio, GLib
        path = Path(os.environ["HOME"]) / "a.txt"
        path.write_text("hello")
        files = [Gio.File.new_for_path(str(path))]
        for tid, end in (("t1", "declined"), ("t2", "failed"), ("t3", "cancelled")):
            self.win.send_files(self.service.peers[0], files)
            self.transfer(tid, "waiting")
            self.wait(lambda: tid in self.win.sent, "the files to be taken")
            self.assertEqual(list(self.buttons(tid)), ["Cancel"])
            self.transfer(tid, end)
            self.assertEqual(list(self.buttons(tid)), ["Try Again"])
        self.service.calls.clear()
        self.service.error = GLib.Error("busy")  # it does not work: the button must come back
        self.buttons("t1")["Try Again"].emit("clicked")
        self.assertEqual(self.buttons("t1"), {})
        self.wait(lambda: self.buttons("t1"), "the button again")
        self.service.error = None
        self.buttons("t1")["Try Again"].emit("clicked")
        self.wait(lambda: "t5" in self.win.sent, "the second transfer")
        self.assertEqual(self.service.calls, [("SendFiles", "a1")] * 2)
        self.assertEqual(self.service.got[-1], {"a.txt": b"hello"})
        self.transfer("t5", "done")
        self.assertEqual((set(self.win.sent), self.buttons("t5")), ({"t2", "t3"}, {}))

    def test_try_again_with_a_text(self):
        self.win.send_text(self.service.peers[1], "https://example.org", "Link")
        self.wait(lambda: self.win.sent, "the text to be taken")
        tid = next(iter(self.win.sent))
        self.transfer(tid, "declined", peer_id="gone")  # it came back under another ID: two have that name
        self.service.calls.clear()
        self.buttons(tid)["Try Again"].emit("clicked")
        self.assertEqual(self.service.calls, [])
        self.transfer(tid, "declined", peer_id="b2")
        self.buttons(tid)["Try Again"].emit("clicked")
        self.assertEqual(self.service.calls, [("SendText", "b2", "https://example.org", "Link")])

    def test_a_picture_from_the_clipboard_is_kept_until_it_has_arrived(self):
        from gi.repository import Gio
        made = Path(tempfile.mkdtemp())
        (made / "Clipboard.png").write_bytes(b"png")
        self.win.send_files(self.service.peers[0], [Gio.File.new_for_path(str(made / "Clipboard.png"))], cleanup_dir=made)
        self.wait(lambda: "t1" in self.win.sent, "the picture to be taken")
        self.transfer("t1", "declined")
        self.assertTrue(made.exists())
        self.transfer("t1", "done")
        self.assertFalse(made.exists())

    def test_two_devices_with_one_name(self):
        self.transfer("t7", "sending", peer_id="b2", done=1, total=2)
        self.assertEqual([self.win.tiles[i].state.get_label() for i in ("a1", "b2")], ["iPhone17,1", "Sending 50 %"])
        self.transfer("t8", "receiving", peer_id="b2", direction="in", done=1, total=4)
        self.assertEqual(self.win.tiles["b2"].state_second.get_label(), "↓ 25 %")
        self.transfer("t7", "done", peer_id="b2")
        self.assertEqual(self.win.tiles["b2"].state.get_label(), "Receiving 25 %")
        self.app.refresh()  # the service was started again and knows none of them
        self.assertEqual(self.win.tiles["b2"].state.get_label(), "iPhone15,2")

    def test_the_keyboard_reaches_a_device(self):
        picked = []
        with mock.patch.object(self.win, "pick_and_send", picked.append):
            self.win.flow.get_child_at_index(1).emit("activate")
        self.assertEqual([p["id"] for p in picked], ["b2"])

    def test_told_how_a_send_ended(self):
        with mock.patch.object(self.win, "is_active", lambda: False):
            for tid, states in (("t1", ("waiting", "sending", "sending", "done", "done")), ("t2", ("waiting", "declined")),
                                ("t3", ("waiting", "failed")), ("t4", ("sending", "cancelled"))):
                for st in states:
                    self.transfer(tid, st)
        self.assertEqual(self.told, ["done-t1", "done-t2", "done-t3"])
        with mock.patch.object(self.win, "is_active", lambda: True):  # it is there to see
            self.transfer("t5", "done")
        self.assertEqual(len(self.told), 3)


if __name__ == "__main__":
    unittest.main()
