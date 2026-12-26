# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests for the desktop service pieces that need no radio: device kinds and the mover."""

import errno
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from aurora_awdl import mover
from aurora_awdl.engine import device_kind
from aurora_awdl.names import MAX_NAME_CHARS, clean_display_name, dns_label, shown_name

POPUP = Path(__file__).resolve().parent.parent / "packaging/plasma/org.aurora.awdl/contents/ui/main.qml"


class DeviceKindTests(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(device_kind("iPhone15,2", ""), "phone")
        self.assertEqual(device_kind("", "Anna's iPad"), "tablet")
        self.assertEqual(device_kind("MacBookAir10,1", ""), "laptop")
        self.assertEqual(device_kind("Mac14,3", "Office Mac mini"), "desktop")
        self.assertEqual(device_kind("Watch6,1", ""), "other")
        self.assertEqual(device_kind("", "linux-box"), "computer")


class NameTests(unittest.TestCase):
    def test_symbols_are_kept(self):
        for name in ('Nick’s Air, 15"', "a/b\\c=d+e;f", "Ноутбук Ника", "Café & Co. <3", "100% {x} [y] #1",
                     "👩‍💻 Laptop", "日本語のMac"):
            self.assertEqual(clean_display_name(name), name)

    def test_cleaning(self):
        self.assertEqual(clean_display_name("  My\tLaptop \n "), "My Laptop")
        self.assertEqual(clean_display_name("a\u2028b"), "a b")
        self.assertEqual(clean_display_name("ab\u200bcd"), "abcd")       # zero-width space
        self.assertEqual(clean_display_name("abc\u202edef"), "abcdef")   # right-to-left override
        self.assertEqual(clean_display_name("x\x00y\x07z"), "xyz")
        self.assertEqual(clean_display_name("Cafe\u0301"), "Café")       # NFC

    def test_rejected(self):
        for bad in ("", "   ", "\n\t", "\u200b", "x" * (MAX_NAME_CHARS + 1), None, 5):
            with self.assertRaises(ValueError):
                clean_display_name(bad)
        self.assertEqual(clean_display_name("x" * MAX_NAME_CHARS), "x" * MAX_NAME_CHARS)

    def test_what_others_call_themselves(self):
        self.assertEqual(shown_name("Anna’s iPhone"), "Anna’s iPhone")
        self.assertEqual(shown_name("a\nb\x1b[31m\u202ec"), "a b[31mc")
        self.assertEqual(shown_name("x" * 100), "x" * (MAX_NAME_CHARS - 1) + "…")
        for nothing in (None, "", " \u200b", b"bytes", 7, ["a"]):
            self.assertEqual(shown_name(nothing, "Apple device"), "Apple device")

    def test_dns_label(self):
        self.assertEqual(dns_label('Nick’s MacBook, Air/15"'), "Nicks-MacBook-Air-15")
        self.assertEqual(dns_label("Nick's Mac"), "Nick-s-Mac")
        self.assertEqual(dns_label("Café"), "Cafe")
        self.assertEqual(dns_label("Ноутбук"), "aurora")
        self.assertEqual(dns_label("---"), "aurora")
        self.assertEqual(dns_label("a.b.local"), "a-b-local")
        long = dns_label("ab-" * 40)
        self.assertLessEqual(len(long), 63)
        self.assertFalse(long.endswith("-"))

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_certificate_from_hostile_name(self):
        from aurora_awdl.http_proto import generate_self_signed_cert
        with tempfile.TemporaryDirectory() as d:
            cert, key = generate_self_signed_cert(Path(d), 'a/b=c+d, "e"/CN=evil')
            self.assertTrue(cert.is_file() and key.is_file())


class MoverTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.home.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_downloads_dir_default_and_xdg(self):
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.home / ".config")}):
            self.assertEqual(mover.downloads_dir(self.home), self.home / "Downloads")
            (self.home / ".config").mkdir()
            (self.home / ".config" / "user-dirs.dirs").write_text('XDG_DOWNLOAD_DIR="$HOME/Hent"\n')
            self.assertEqual(mover.downloads_dir(self.home), self.home / "Hent")

    def test_free_name(self):
        d = self.home
        self.assertEqual(mover.free_name(d, "a.jpg"), d / "a.jpg")
        (d / "a.jpg").touch()
        (d / "a (1).jpg").touch()
        self.assertEqual(mover.free_name(d, "a.jpg"), d / "a (2).jpg")
        (d / ".hidden").touch()
        self.assertEqual(mover.free_name(d, ".hidden"), d / ".hidden (1)")

    def test_main_moves_the_box(self):
        box = Path(self.tmp.name) / "box"
        box.mkdir()
        (box / "photo.jpg").write_bytes(b"new")
        (box / "Folder").mkdir()
        (box / "Folder" / "x.txt").write_text("x")
        dl = self.home / "Downloads"
        dl.mkdir()
        (dl / "photo.jpg").write_bytes(b"old")
        env = {**os.environ, "HOME": str(self.home), "XDG_CONFIG_HOME": str(self.home / ".config")}
        out = subprocess.run([sys.executable, "-I", mover.__file__, str(box)], env=env,
                             capture_output=True, text=True, check=True).stdout
        paths = json.loads(out)
        self.assertEqual(sorted(Path(p).name for p in paths), ["Folder", "photo (1).jpg"])
        self.assertEqual((dl / "photo.jpg").read_bytes(), b"old")
        self.assertEqual((dl / "photo (1).jpg").read_bytes(), b"new")
        self.assertTrue((dl / "Folder" / "x.txt").is_file())
        self.assertEqual(list(box.iterdir()), [])

    def test_across_file_systems(self):
        """Nothing half copied has the file's name, and what an earlier try left is replaced."""
        box, dl = Path(self.tmp.name) / "box", self.home / "Downloads"
        (box / "Folder").mkdir(parents=True)
        (box / "Folder" / "x.txt").write_text("x")
        (box / "a.jpg").write_bytes(b"new")
        dl.mkdir()
        (dl / "a.jpg").write_bytes(b"old")
        part = dl / ".awdl-box.part"
        part.write_bytes(b"ha")
        rename = os.rename

        def other_fs(a, b):
            if Path(a).parent == box:
                raise OSError(errno.EXDEV, "another file system")
            rename(a, b)
        with mock.patch.object(mover.os, "rename", other_fs):
            got = [mover.move_in(e, dl, part) for e in sorted(box.iterdir())]
            self.assertEqual([p.name for p in got], ["Folder", "a (1).jpg"])
            self.assertEqual((dl / "a (1).jpg").read_bytes() + (dl / "a.jpg").read_bytes(), b"newold")
            self.assertEqual(sorted(p.name for p in dl.iterdir()), ["Folder", "a (1).jpg", "a.jpg"])
            self.assertEqual(list(box.iterdir()), [])
            (box / "big").write_bytes(b"x")
            with mock.patch.object(mover, "clone_or_copy", side_effect=OSError(errno.ENOSPC, "full")):
                with self.assertRaises(OSError):
                    mover.move_in(box / "big", dl, part)
            self.assertTrue((box / "big").exists())
            self.assertEqual(len(list(dl.iterdir())), 3)


class PopupTests(unittest.TestCase):
    """The Plasma popup runs commands, through a shell, with words that come from devices nearby."""

    def test_every_command_is_made_of_words(self):
        qml = POPUP.read_text()
        self.assertEqual(sorted(re.findall(r"\bconnectSource\((.*)\);", qml)), ["command(words)", "waiting"])
        self.assertIn("waiting = command([", qml)
        for call in re.findall(r"runCtl\((.*?)\)[;\n]", qml):
            self.assertNotIn("+", call)

    def test_quoting(self):
        tool = shutil.which("qml6") or shutil.which("qml", path="/usr/lib/qt6/bin")
        if tool is None:
            self.skipTest("no qml tool")
        words = ["send-to", "x;touch /tmp/ran", "it's $(id) `id` \\ \"q\"", "", "a b\n*", 12]
        function = re.search(r"    function command\(words\) \{.*?\n    \}\n", POPUP.read_text(), re.S).group()
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "t.qml"
            f.write_text("import QtQuick\nItem {\n" + function + "    Component.onCompleted: { console.log(\"OUT\" + "
                         f"JSON.stringify(command({json.dumps(words)}))); Qt.exit(0) }}\n}}\n")
            res = subprocess.run([tool, str(f)], capture_output=True, text=True, timeout=30,
                                 env={**os.environ, "QT_QPA_PLATFORM": "offscreen", "QT_FORCE_STDERR_LOGGING": "1"})
        line = json.loads(res.stderr.partition("OUT")[2].splitlines()[0])
        self.assertEqual(shlex.split(line), ["/usr/bin/aurora-awdl-applet-ctl", *map(str, words)])


if __name__ == "__main__":
    unittest.main()
