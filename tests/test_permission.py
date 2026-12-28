# SPDX-License-Identifier: GPL-2.0-only
"""A session that may not use the service, and then may: with a polkit of our own on a private bus."""

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from tests.test_desk import BUS, ROOT, Gio, GLib
from tests.test_service import COMMAND, DAEMON
from tests.ui_probe import Ui, probe

INSIDE = os.environ.get("AWDL_TEST_POLKIT") == "1"
POLKIT = """<node><interface name="org.freedesktop.PolicyKit1.Authority"><method name="CheckAuthorization">
 <arg type="(sa{sv})" direction="in"/><arg type="s" direction="in"/><arg type="a{ss}" direction="in"/><arg type="u" direction="in"/>
 <arg type="s" direction="in"/><arg type="(bba{ss})" direction="out"/></method></interface></node>"""


@unittest.skipIf(INSIDE, "this is the run inside")
class OnABus(unittest.TestCase):
    def test_permission(self):
        if Gio is None or not shutil.which("dbus-run-session") or not probe():
            self.skipTest("PyGObject, dbus-run-session or ui/core's probe is missing")
        if os.getuid() == 0:
            self.skipTest("root may always use it")
        # One case is slow by nature: it runs beside the others, on a bus of its own
        slow = "test_a_command_waits_for_the_password"
        others = [n for n in unittest.defaultTestLoader.getTestCaseNames(PermissionTests) if n != slow]
        with tempfile.NamedTemporaryFile("w", suffix=".conf") as conf:
            conf.write(BUS)
            conf.flush()
            runs = [subprocess.Popen(["dbus-run-session", f"--config-file={conf.name}", "--", sys.executable, "-W", "ignore", "-m", "unittest", "-v",
                                      *(f"tests.test_permission.PermissionTests.{n}" for n in names)],
                                     env={**os.environ, "AWDL_TEST_POLKIT": "1", "AURORA_AWDL_BUS": "session"}, cwd=ROOT,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for names in ([slow], others)]
            for run in runs:
                self.addCleanup(run.kill)
            said = [run.communicate(timeout=90)[0] for run in runs]
        self.assertEqual([run.returncode for run in runs], [0, 0], "\n".join(s[-9000:] for s in said))


@unittest.skipUnless(INSIDE, "runs on its own bus")
class PermissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        loop = GLib.MainLoop()
        threading.Thread(target=loop.run, daemon=True).start()
        cls.addClassCleanup(loop.quit)
        cls.bus = bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)

        def check(_bus, _sender, _path, _interface, _method, args, answer):
            cls.asked.append(args.unpack()[3])
            says = GLib.Variant("((bba{ss}))", ((cls.yes, False, {}),))
            GLib.timeout_add(int(cls.typing * 1000), lambda: answer.return_value(says))
        node = Gio.DBusNodeInfo.new_for_xml(POLKIT)
        bus.register_object("/org/freedesktop/PolicyKit1/Authority", node.interfaces[0], check, None, None)
        got = threading.Event()
        Gio.bus_own_name_on_connection(bus, "org.freedesktop.PolicyKit1", Gio.BusNameOwnerFlags.NONE, lambda *_: got.set(), None)
        assert got.wait(5)

    def setUp(self):
        type(self).yes, type(self).typing, type(self).asked = False, 0, []  # typing: seconds until the password is there
        self.state = tempfile.TemporaryDirectory(prefix="awdl-permission-")
        self.addCleanup(self.state.cleanup)
        self.start()

    def start(self):
        # An interface that no computer has: nothing here goes near the radio
        self.daemon = subprocess.Popen([DAEMON, "--session-bus", "--no-ble", "--no-neighbors", "-i", "none0", "--state-dir", self.state.name,
                                        "--name", "Air"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda one=self.daemon: (one.terminate(), one.wait(10)))
        self.wait(self.owned, "the service")

    def stop(self):
        self.daemon.terminate()
        self.daemon.wait(10)

    def owned(self):
        return self.bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner",
                             GLib.Variant("(s)", ("org.aurora.Awdl1",)), None, 0, -1, None).unpack()[0]

    def wait(self, ready, what, timeout=10):
        end = time.monotonic() + timeout
        while not ready():
            self.assertLess(time.monotonic(), end, f"waited in vain for {what}")
            time.sleep(0.05)

    def ui(self, **options):
        ui = Ui(options)
        self.addCleanup(ui.close)
        return ui

    def test_no_and_then_yes(self):
        ui, widget = self.ui(), self.ui(role="widget")
        for one in (ui, widget):
            self.wait(lambda: one.part("main").get("page") == "refused", "the page that says no")
            self.assertIn("ot allowed", one.part("main")["line"])
        time.sleep(0.3)  # for all that it wants to know
        self.assertEqual(self.asked.count(1), 1)  # one password question, and the panel's widget, which begins with every session, has none
        self.assertIn(0, self.asked)
        res = subprocess.run([COMMAND, "discover"], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("ot allowed", res.stderr)
        for command, says in (("status", "Not allowed to use AWDL"), ("doctor", "This session may not use the service")):
            self.assertIn(says, subprocess.run([COMMAND, command, "-i", "lo"], capture_output=True, text=True, timeout=30).stdout)
        # Still no: the button asks, and nothing changes
        self.asked.clear()
        ui.do("allow")
        self.wait(lambda: 1 in self.asked, "polkit to be asked")
        time.sleep(0.3)
        self.assertEqual(ui.part("main")["page"], "refused")
        # Now yes: the button brings it back at once, and the other finds out by itself
        type(self).yes = True
        ui.do("allow")
        self.wait(lambda: ui.part("main")["page"] != "refused", "the interface to come back", timeout=3)
        self.assertEqual(ui.part("main")["name"], "Air")
        self.wait(lambda: widget.part("main")["page"] != "refused", "the widget to come back", timeout=14)

    def test_a_command_waits_for_the_password(self):
        # A service that says nothing gets 20 s. This one does, and it is the user who is slow.
        type(self).yes, type(self).typing = True, 21
        res = subprocess.run([COMMAND, "status", "-i", "lo"], capture_output=True, text=True, timeout=30)
        self.assertIn("service:   off", res.stdout)  # its own answer, not "not running"
        self.assertEqual(self.asked, [1])

    def test_it_does_not_ask_more_with_every_restart(self):
        widget = self.ui(role="widget")
        for _ in range(4):
            self.wait(lambda: widget.part("main").get("page") == "refused", "the page that says no")
            self.stop()
            self.wait(lambda: widget.part("main")["page"] == "problem", "the page that says it is gone")
            self.start()
        self.wait(lambda: widget.part("main")["page"] == "refused", "the page that says no")
        time.sleep(0.3)
        self.asked.clear()
        time.sleep(10.5)
        self.assertIn(len(self.asked), (1, 2))  # every ten seconds

    def test_nobody_starts_a_stopped_service(self):
        ui = self.ui()
        self.wait(lambda: ui.part("main").get("page") == "refused", "the page that says no")
        self.daemon.terminate()
        self.wait(lambda: ui.part("main")["page"] == "problem", "the page that says it is gone")
        time.sleep(0.3)
        self.assertFalse(self.owned())
