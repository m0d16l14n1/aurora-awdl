# SPDX-License-Identifier: GPL-2.0-only
"""The panel icon, the notifications and the dialogs of ui/core, with a desktop of our own on a private bus."""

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

ROOT = Path(__file__).resolve().parent.parent
INSIDE = os.environ.get("AWDL_TEST_DESK") == "1"

try:
    from gi.repository import Gio, GLib
except ImportError:
    Gio = None

from tests.ui_probe import Ui, probe

DESKTOP = """<node>
<interface name="org.freedesktop.Notifications">
 <method name="Notify"><arg type="s" direction="in"/><arg type="u" direction="in"/><arg type="s" direction="in"/>
  <arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="as" direction="in"/><arg type="a{sv}" direction="in"/>
  <arg type="i" direction="in"/><arg type="u" direction="out"/></method>
 <method name="CloseNotification"><arg type="u" direction="in"/></method>
</interface>
<interface name="org.kde.StatusNotifierWatcher">
 <method name="RegisterStatusNotifierItem"><arg type="s" direction="in"/></method>
</interface>
<interface name="org.freedesktop.portal.FileChooser">
 <method name="OpenFile"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="a{sv}" direction="in"/>
  <arg type="o" direction="out"/></method>
</interface>
<interface name="org.freedesktop.portal.Request"><method name="Close"/></interface></node>"""
NOTE, WATCHER = "org.freedesktop.Notifications", "org.kde.StatusNotifierWatcher"
PORTAL, PORTAL_PATH = "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop"
ITEM, MENU = ("/StatusNotifierItem", "org.kde.StatusNotifierItem"), ("/MenuBar", "com.canonical.dbusmenu")


# A bus that starts nothing: the real portal would show its dialog on the screen of whoever runs this
BUS = """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>unix:tmpdir=/tmp</listen><auth>EXTERNAL</auth>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy></busconfig>"""


@unittest.skipIf(INSIDE, "this is the run inside")
class OnABus(unittest.TestCase):
    def test_desk(self):
        if Gio is None or not shutil.which("dbus-run-session") or not probe():
            self.skipTest("PyGObject, dbus-run-session or ui/core's probe is missing")
        with tempfile.NamedTemporaryFile("w", suffix=".conf") as conf:
            conf.write(BUS)
            conf.flush()
            self.run_inside(conf.name)

    def run_inside(self, conf):
        env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
        res = subprocess.run(["dbus-run-session", f"--config-file={conf}", "--", sys.executable, "-W", "ignore", "-m", "unittest", "-v", "tests.test_desk"],
                             env={**env, "AWDL_TEST_DESK": "1"}, cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, f"\n{res.stdout[-3000:]}\n{res.stderr[-6000:]}")


@unittest.skipUnless(INSIDE, "runs on its own bus")
class DeskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loop = GLib.MainLoop()
        threading.Thread(target=cls.loop.run, daemon=True).start()
        cls.notes, cls.closed, cls.items, cls.signals, cls.delay = {}, [], [], [], 0.0
        cls.bus = Gio.bus_get_sync(Gio.BusType.SESSION)
        info = Gio.DBusNodeInfo.new_for_xml(DESKTOP)
        for path, iface in (("/org/freedesktop/Notifications", NOTE), ("/StatusNotifierWatcher", WATCHER)):
            cls.bus.register_object(path, info.lookup_interface(iface), cls.asked, None, None)
        cls.dialogs, cls.dismissed = [], []
        cls.xml = info
        cls.bus.register_object(PORTAL_PATH, info.lookup_interface("org.freedesktop.portal.FileChooser"), cls.dialog, None, None)
        cls.own(NOTE)
        cls.panel = cls.own(WATCHER)
        cls.bus.signal_subscribe(None, None, None, None, None, Gio.DBusSignalFlags.NONE,
                                 lambda _c, _s, _p, iface, name, args: cls.signals.append((iface, name, args.unpack())))

    @classmethod
    def own(cls, name):
        return Gio.bus_own_name_on_connection(cls.bus, name, Gio.BusNameOwnerFlags.NONE, None, None)

    @classmethod
    def asked(cls, _conn, sender, _path, _iface, method, args, inv):
        a = args.unpack()
        if method == "Notify":
            number = a[1] or len(cls.notes) + 1
            cls.notes[number] = {"title": a[3], "body": a[4], "actions": a[5], "urgent": a[6]["urgency"] == 2, "old": a[1]}
            GLib.timeout_add(int(cls.delay * 1000), lambda: inv.return_value(GLib.Variant("(u)", (number,))))
            return
        if method == "CloseNotification":
            cls.closed.append(a[0])
        else:
            cls.items.append((sender, a[0]))
        inv.return_value(None)

    @classmethod
    def dialog(cls, _conn, sender, _path, _iface, _method, args, inv):
        _parent, title, options = args.unpack()
        request = f"{PORTAL_PATH}/request/{len(cls.dialogs) + 1}"
        cls.bus.register_object(request, cls.xml.lookup_interface("org.freedesktop.portal.Request"),
                                lambda *a: (cls.dismissed.append(request), a[-1].return_value(None)), None, None)
        cls.dialogs.append((title, options, sender, request))
        inv.return_value(GLib.Variant("(o)", (request,)))

    def choose(self, dialog, code, *uris):
        """What the user does in the desktop's dialog."""
        self.bus.emit_signal(dialog[2], dialog[3], "org.freedesktop.portal.Request", "Response",
                             GLib.Variant("(ua{sv})", (code, {"uris": GLib.Variant("as", uris)})))

    def setUp(self):
        for l in (self.notes, self.closed, self.items, self.signals):
            l.clear()
        type(self).delay = 0.0

    def start(self, scene):
        ui = Ui({"backend": "demo", "scene": scene, "desk": True, "tray": True, "portal": True})
        self.addCleanup(ui.close)
        self.name = self.wait(lambda: self.items)[0][1]
        self.wait(lambda: ui.part("main").get("page") == "ready")
        return ui

    def wait(self, pred, timeout=5):
        end = time.monotonic() + timeout
        while not (got := pred()):
            self.assertLess(time.monotonic(), end, (self.notes, self.items))
            time.sleep(0.01)
        return got

    def call(self, where, method, sig, *args, iface=None):
        got = self.bus.call_sync(self.name, where[0], iface or where[1], method, GLib.Variant(sig, args) if sig else None,
                                 None, 0, 3000, None)
        return got.unpack() if got else ()

    def menu(self):
        """{label: (number, properties)}"""
        _, (_, _, items) = self.call(MENU, "GetLayout", "(iias)", 0, -1, [])
        return {p.get("label", f"-{n}"): (n, p) for n, p, _ in items}

    def click(self, label):
        self.call(MENU, "Event", "(isvu)", self.menu()[label][0], "clicked", GLib.Variant("s", ""), 0)

    def test_icon_and_menu(self):
        ui = self.start("main")
        (props,) = self.call(ITEM, "GetAll", "(s)", ITEM[1], iface="org.freedesktop.DBus.Properties")
        self.assertEqual((props["Id"], props["Status"], props["Menu"]), ("aurora-awdl", "Active", "/MenuBar"))
        self.assertTrue(all(len(data) == w * h * 4 for w, h, data in props["IconPixmap"]))
        menu = self.menu()
        self.assertEqual(menu["Known devices can send to me"][1]["toggle-state"], 1)
        self.click("Everyone")
        self.wait(lambda: ui.part("main")["mode"] == "everyone")
        self.wait(lambda: self.menu()["Everyone"][1]["toggle-state"] == 1)
        self.assertIn("LayoutUpdated", [s[1] for s in self.signals])
        # A click on the menu as it was does not hit what is in that place now
        old = menu["Nobody can send to me"][0]
        self.call(MENU, "Event", "(isvu)", old, "clicked", GLib.Variant("s", ""), 0)
        self.call(ITEM, "ProvideXdgActivationToken", "(s)", "tk")
        self.call(ITEM, "Activate", "(ii)", 900, 20)
        (popup,) = self.wait(lambda: ui.said("window"))
        self.assertEqual((popup["page"], popup["x"], popup["y"], popup["token"]), ("popup", 900, 20, "tk"))
        self.assertEqual(ui.part("main")["mode"], "everyone")
        self.click("Quit")
        self.wait(lambda: ui.said("quit"))

    def test_a_panel_that_starts_again(self):
        self.start("main")
        Gio.bus_unown_name(self.panel)
        self.items.clear()
        type(self).panel = self.own(WATCHER)
        self.wait(lambda: self.items)

    def test_a_request(self):
        ui = self.start("offer")
        number, note = self.wait(lambda: list(self.notes.items()))[0]
        self.assertEqual((note["title"], note["body"], note["urgent"]), ("Mia’s iPhone", "Would like to share 3 photos", True))
        self.assertIn("accept", note["actions"][::2])
        self.wait(lambda: "Accept" in self.menu())
        time.sleep(0.1)  # its number is known by then
        self.bus.emit_signal(None, "/org/freedesktop/Notifications", NOTE, "ActionInvoked", GLib.Variant("(us)", (number, "accept")))
        self.wait(lambda: not ui.part("offers"))
        self.wait(lambda: number in self.closed)

    def test_answered_before_the_notification_is_there(self):
        type(self).delay = 0.5
        ui = self.start("offer")
        ui.do("answer", id=self.wait(lambda: ui.part("offers"))[0]["key"], yes=False)
        self.wait(lambda: self.closed == [1])
        self.assertEqual(ui.part("offers"), [])

    def test_the_dialog_for_files(self):
        ui = self.start("main")
        near = self.wait(lambda: ui.part("peers"))[0]["key"]
        here = Path(__file__).resolve().as_uri()
        ui.do("send", id=near)  # nothing is chosen yet
        self.wait(lambda: ui.said("choose"))  # this desktop has no portal: the interface's own dialog
        ui.do("chosen", files=[])
        name = self.own(PORTAL)
        self.addCleanup(Gio.bus_unown_name, name)
        time.sleep(0.1)

        ui.do("choose")
        first = self.wait(lambda: self.dialogs)[0]
        self.assertEqual((first[0], first[1]["accept_label"], first[1]["multiple"]), ("Choose files, then a device", "Choose", True))
        time.sleep(0.1)  # it knows the name of the dialog by then
        ui.do("choose")  # it was behind another window
        self.wait(lambda: self.dismissed == [first[3]])
        second = self.wait(lambda: self.dialogs[1:])[0]
        time.sleep(0.1)
        self.choose(second, 0, here)
        self.wait(lambda: ui.part("pending").get("title") == "test_desk.py")
        self.wait(lambda: ui.said("chosen"))

        ui.do("choose", folder=True)
        third = self.wait(lambda: self.dialogs[2:])[0]
        self.assertEqual((third[1]["directory"], third[1]["multiple"]), (True, False))
        time.sleep(0.1)
        self.choose(third, 1)  # no, after all
        time.sleep(0.2)
        self.assertEqual((len(ui.said("choose")), len(ui.said("chosen")), ui.part("pending")["count"]), (1, 1, 1))
