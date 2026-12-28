# SPDX-License-Identifier: GPL-2.0-only
"""What comes with the programs: "Send with AWDL" in the file managers' menus, the list in install.sh of what
it takes away again, and the commands in the README. The installer itself: tests/test_install.py."""

import configparser
import os
from pathlib import Path
import re
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

from tests.tools import ROOT, built

COMMAND = built("aurora-awdl")
MENUS = ROOT / "packaging/file-managers"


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
        send = ["aurora-awdl-ui", "--send"]
        self.assertEqual(started, [[*send, "/a b", "/c'$(id)"], [*send, "/old"]])
        self.assertEqual({m["label"] for m in made}, {"Send with AWDL"})

    def test_the_others(self):
        for name, group in (("dolphin.desktop", "Desktop Action sendAwdl"), ("nemo.nemo_action", "Nemo Action"),
                            ("thunar.desktop", "Desktop Entry")):
            with self.subTest(name):
                menu = configparser.ConfigParser(interpolation=None)
                menu.optionxform = str
                menu.read(MENUS / name)
                self.assertEqual(menu[group]["Exec"], "aurora-awdl-ui --send %F")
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


@unittest.skipUnless(COMMAND and shutil.which("unshare"), "aurora-awdl is not built, or no unshare")
class ReadmeTests(unittest.TestCase):
    def run_all(self, commands):
        """Each for three seconds at most, in an empty home without a network, a desktop or a service."""
        with tempfile.TemporaryDirectory() as home:
            env = {"PATH": os.environ["PATH"], "HOME": home, "XDG_RUNTIME_DIR": home, "AURORA_AWDL_BUS": f"{home}/none",
                   "DBUS_SYSTEM_BUS_ADDRESS": f"unix:path={home}/none", "DBUS_SESSION_BUS_ADDRESS": f"unix:path={home}/none"}
            started = [subprocess.Popen(["unshare", "-rn", "timeout", "-k1", "3", COMMAND, *words], cwd=home, env=env, text=True,
                                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) for words in commands]
            return [p.communicate(timeout=30)[0] for p in started]

    def test_every_command_exists(self):
        text = (ROOT / "README.md").read_text()
        found = re.findall(r"^(?:sudo )?aurora-awdl (.*)$", text, re.M) + re.findall(r"`aurora-awdl ([^`]*)`", text)
        self.assertGreater(len(found), 15)
        unknown = "There is no (command|option)|has no option|No such command|what is .* for\\?|needs a value|is missing|--help says"
        for command, said in zip(found, self.run_all(shlex.split(c, comments=True) for c in found)):
            with self.subTest(command):
                self.assertNotRegex(said, unknown)
        for said in self.run_all([["fly"], ["on", "now"], ["send", "--fast", "x"], ["display", "fly"], ["clipboard", "fly"], ["airplay", "info"],
                                  ["display", "serve", "--fast", "1"], ["handoff", "push-url"]]):
            self.assertRegex(said, unknown)


if __name__ == "__main__":
    unittest.main()
