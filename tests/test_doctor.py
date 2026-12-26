# SPDX-License-Identifier: GPL-2.0-only
"""`aurora-awdl doctor` on made-up computers, and "Send with AWDL" in the file managers' menus."""

import configparser
import contextlib
import io
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

from aurora_awdl import cli, doctor
from aurora_awdl.awdl import no_service, why_no_interface
from aurora_awdl.doctor import BAD, OK, WARN, Finding

ROOT = Path(__file__).resolve().parent.parent
MENUS = ROOT / "packaging/file-managers"


class Computer(unittest.TestCase):
    """@self.root stands for /; @self.put() writes a file there."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def put(self, path, text=""):
        f = self.root / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)

    def patch(self, name, value):
        p = mock.patch.object(doctor, name, value)
        p.start()
        self.addCleanup(p.stop)

    def states(self, findings):
        findings = list(findings)
        for f in findings:
            self.assertTrue(f.what)
            self.assertTrue(f.hint or f.state != BAD, f"says nothing about what to do: {f.what}")
        return [f.state for f in findings]


class InterfaceTests(Computer):
    def test_why_there_is_none(self):
        self.assertIn("not loaded", why_no_interface("awdl0", self.root)[0])
        self.put("sys/module/apple_centauri/version")
        why, hint = why_no_interface("awdl0", self.root)
        self.assertIn("has no AWDL", why)
        self.assertIn("newer kernel", hint)
        self.put("sys/module/apple_centauri/parameters/awdl_enable", "N\n")
        why, hint = why_no_interface("awdl0", self.root)
        self.assertIn("turned off", why)
        self.assertIn("options apple_centauri awdl_enable=1", hint)
        self.put("etc/modprobe.d/aurora-awdl.conf")  # what install.sh writes: only the restart is missing
        why, hint = why_no_interface("awdl0", self.root)
        self.assertIn("turned off", why)
        self.assertTrue(hint.startswith("Restart"))
        self.put("sys/module/apple_centauri/parameters/awdl_enable", "Y\n")
        self.assertIn("did not make awdl0", why_no_interface("awdl0", self.root)[0])

    def test_window_and_panel_name_the_doctor(self):
        self.assertIn("aurora-awdl doctor", no_service("no-such-if"))
        self.assertIn("(aurora-awdld) is not running", no_service("lo"))

    def test_link(self):
        self.patch("link_state", lambda _n: (7, True, True))
        self.assertEqual(self.states(doctor.interface("awdl0", self.root)), [OK])
        self.patch("link_state", lambda _n: (7, True, False))
        self.assertEqual(self.states(doctor.interface("awdl0", self.root)), [OK, BAD])
        self.patch("link_state", lambda _n: (7, False, False))  # turned off, as it should be
        self.assertEqual(self.states(doctor.interface("awdl0", self.root)), [OK])

    def test_networkmanager(self):
        self.patch("link_state", lambda _n: (7, True, True))
        self.put("run/NetworkManager/NetworkManager.pid")
        self.assertEqual(self.states(doctor.interface("awdl0", self.root)), [OK, WARN])
        self.put("run/udev/data/n7", "E:NM_UNMANAGED=1\n")
        self.assertEqual(self.states(doctor.interface("awdl0", self.root)), [OK])


class ServiceTests(Computer):
    def silent(self, installed, enabled, link):
        answers = {"cat": 0 if installed else 1, "is-enabled": 0 if enabled else 1}
        self.patch("_run", lambda _ctl, verb, _unit: (answers[verb], ""))
        self.patch("link_state", lambda _n: (7, True, True) if link else (0, False, False))
        (found,) = doctor.service(None, None)
        self.states([found])
        return found.state, found.what

    def test_it_does_not_answer(self):
        self.assertEqual(self.silent(False, False, True), (BAD, "The AWDL service is not installed"))
        self.assertEqual(self.silent(True, False, True), (BAD, "The AWDL service is not enabled"))
        self.assertEqual(self.silent(True, True, True), (BAD, "The AWDL service is not running"))
        self.assertEqual(self.silent(True, True, False)[0], OK)  # what is wrong is the interface, said there

    def test_it_answers(self):
        on = {"enabled": True, "receiving": True, "status": "on", "name": "Air"}
        self.assertEqual(self.states(doctor.service(on, True)), [OK])
        self.assertEqual(self.states(doctor.service({**on, "receiving": False}, None)), [OK, WARN])
        self.assertEqual(self.states(doctor.service(on, False)), [OK, BAD])
        (found,) = doctor.service({"enabled": False, "status": "error", "detail": "no address"}, True)
        self.assertEqual((found.state, found.what), (BAD, "no address"))
        for status in ("off", "starting", "unavailable"):
            self.assertEqual(self.states(doctor.service({"enabled": False, "status": status}, True)), [WARN])


class RestTests(Computer):
    def test_bluetooth(self):
        self.patch("shutil", types.SimpleNamespace(which=lambda t: t))
        self.assertEqual(self.states(doctor.bluetooth(None, self.root)), [BAD])
        self.put("sys/class/bluetooth/hci0/x")
        self.assertEqual(self.states(doctor.bluetooth(True, self.root)), [OK])
        self.assertEqual(self.states(doctor.bluetooth(None, self.root)), [OK])
        self.assertEqual(self.states(doctor.bluetooth(False, self.root)), [BAD])
        self.patch("shutil", types.SimpleNamespace(which=lambda t: None if t == "btmon" else t))
        (found,) = doctor.bluetooth(True, self.root)
        self.assertEqual((found.state, found.what), (BAD, "btmon not found"))

    def wall(self, firewalld=False, run=lambda *_: (127, "")):
        return self.states(doctor.firewall(firewalld, self.root, run))

    def test_ufw(self):
        self.put("etc/ufw/ufw.conf", "ENABLED=no\n")
        self.assertEqual(self.wall(), [OK])
        self.put("etc/ufw/ufw.conf", "ENABLED=yes\n")
        self.assertEqual(self.wall(), [WARN])  # user6.rules cannot be read
        self.put("etc/ufw/user6.rules", "-A ufw6-user-input -p tcp --dport 22 -j ACCEPT\n")
        self.assertEqual(self.wall(), [BAD])
        self.put("etc/ufw/user6.rules", "-A ufw6-user-input -i awdl0 -p tcp --dport 8770 -j ACCEPT\n")
        self.assertEqual(self.wall(), [OK])

    def test_firewalld(self):
        self.assertEqual(self.wall(True, lambda *_: (0, "yes")), [OK])
        self.assertEqual(self.wall(True, lambda *_: (1, "no")), [BAD])
        self.assertEqual(self.wall(True, lambda _c, port: (int(port.endswith("udp")), "")), [BAD])
        self.assertEqual(self.wall(True, lambda *_: (253, "not authorized")), [WARN])

    def test_nft(self):
        self.patch("os", types.SimpleNamespace(geteuid=lambda: 0))
        rules = "table inet filter {\n chain input {\n  type filter hook input priority filter; policy drop;\n"
        self.assertEqual(self.wall(run=lambda *_: (0, rules)), [WARN])
        self.assertEqual(self.wall(run=lambda *_: (0, rules + '  iifname "awdl0" accept\n')), [OK])
        self.assertEqual(self.wall(run=lambda *_: (0, "")), [OK])

    def test_a_missing_or_hanging_program(self):
        self.assertEqual(doctor._run("no-such-program"), (127, ""))
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("x", 10)):
            self.assertEqual(doctor._run("x"), (127, ""))

    def test_command(self):
        for found, code, last in (
                ([Finding(OK, "Fine", "not shown"), Finding(WARN, "Hm", "a\nb")], 0, "Nothing is in the way of AWDL."),
                ([Finding(BAD, "Broken", "fix it")], 1, "1 thing in the way of AWDL."),
                ([Finding(BAD, "A", "a"), Finding(BAD, "B", "b")], 1, "2 things in the way of AWDL.")):
            out = io.StringIO()
            with mock.patch.object(doctor, "examine", return_value=found), contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["doctor"]), code)
            self.assertEqual(out.getvalue().splitlines()[-1], last)
            self.assertNotIn("not shown", out.getvalue())
        self.assertEqual(doctor.report([Finding(WARN, "Hm", "a\nb")]).splitlines()[:3], ["! Hm", "    a", "    b"])

    def test_this_computer(self):
        """Whatever it finds here: it comes to an end, and has an answer to each point."""
        found = doctor.examine("no-such-if")
        self.states(found)
        self.assertIn(BAD, [f.state for f in found])


class FileManagerTests(unittest.TestCase):
    def test_nautilus(self):
        made, started = [], []

        class Item:
            def __init__(self, **kw):
                made.append(kw)

            def connect(self, signal, call):
                assert signal == "activate"
                self.click = call

        def file(path):
            return types.SimpleNamespace(get_location=lambda: types.SimpleNamespace(get_path=lambda: path))
        repo = types.ModuleType("gi.repository")
        repo.GObject = types.SimpleNamespace(GObject=type("GObject", (), {}))
        repo.Nautilus = types.SimpleNamespace(MenuProvider=type("MenuProvider", (), {}), MenuItem=Item)
        with mock.patch.dict(sys.modules, {"gi": types.ModuleType("gi"), "gi.repository": repo}), \
                mock.patch("subprocess.Popen", lambda cmd, **_kw: started.append(cmd)):
            menu = runpy.run_path(str(MENUS / "nautilus.py"))["AuroraAwdlMenu"]()
            self.assertEqual(menu.get_file_items([]), [])
            self.assertEqual(menu.get_file_items([file("/a"), file(None)]), [])  # e.g. on a phone over MTP
            (item,) = menu.get_file_items([file("/a b"), file("/c'$(id)")])
            item.click(item)
            (item,) = menu.get_file_items("the window", [file("/old")])
            item.click(item)
        send = ["aurora-awdl-gtk", "--send"]
        self.assertEqual(started, [[*send, "/a b", "/c'$(id)"], [*send, "/old"]])
        self.assertEqual({m["label"] for m in made}, {"Send with AWDL"})

    def test_the_others(self):
        for name, group in (("dolphin.desktop", "Desktop Action sendAwdl"), ("nemo.nemo_action", "Nemo Action"),
                            ("thunar.desktop", "Desktop Entry")):
            with self.subTest(name):
                menu = configparser.ConfigParser(interpolation=None)
                menu.optionxform = str
                menu.read(MENUS / name)
                self.assertEqual(menu[group]["Exec"], "aurora-awdl-gtk --send %F")
        self.assertIn("inode/directory;", (MENUS / "dolphin.desktop").read_text())

    def test_installer_takes_away_what_it_puts_there(self):
        text = (ROOT / "install.sh").read_text()
        removed = text.partition("FILES=(")[2].partition("\n)")[0].split()
        for line in text.splitlines():
            if line.startswith("install -Dm") and "$(" not in line:
                self.assertIn(line.split()[-1], removed)
                source = line.split('"')[1].replace("$P", str(ROOT / "packaging"))
                self.assertTrue(os.path.isfile(source), source)
        self.assertIn("/etc/modprobe.d/aurora-awdl.conf", removed)

    @unittest.skipUnless(shutil.which("bash"), "no bash")
    def test_installer_can_be_read(self):
        self.assertEqual(subprocess.run(["bash", "-n", str(ROOT / "install.sh")]).returncode, 0)


if __name__ == "__main__":
    unittest.main()
