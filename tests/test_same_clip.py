# SPDX-License-Identifier: GPL-2.0-only
"""The shared clipboard: the service in Rust and the helper of a Mac have to come to the same digits, take the
same certificates, and read the same lists and names. See tests/test_same.py."""

import base64
import json
import os
from pathlib import Path
import random
import re
import tempfile
import unicodedata
import unittest

from aurora_awdl.clipcopy import ClipError, list_inside, split_path
from aurora_awdl.clipdata import file_uri, paths_of
from aurora_awdl.clippair import Devices, Identity, check_cert, clean_name, code_for, commitment, fingerprint
from tests.test_same import PROBE, Probe

LETTERS = "ab.~-_ %/\\?#&=+:;'\"()[]é漢🙂\u0301\u200b\u202e\t\n\r\0\x1b\x7f\u00a0"


@unittest.skipUnless(PROBE, "the probe is not built")
class SameClip(unittest.TestCase):
    def setUp(self):
        self.rust, self.rnd = Probe(), random.Random(7)
        self.addCleanup(self.rust.close)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def text(self, most, letters=LETTERS):
        return "".join(self.rnd.choices(letters, k=self.rnd.randrange(most)))

    def test_digits(self):
        me, mac = Identity(self.dir / "a"), Identity(self.dir / "b")
        for _ in range(500):
            a, b = self.rnd.randbytes(16).hex(), self.rnd.randbytes(16).hex()
            self.assertEqual(self.rust("clip_code", a=me.fp, b=mac.fp, c=a, d=b),
                             [commitment(me.fp), code_for(me.pem, mac.pem, a, b)])

    def test_names(self):
        for _ in range(2000):
            text = self.text(63, re.sub(r"\s", "", LETTERS) + " ")  # which become spaces; a longer one ends in "…"
            wanted = re.sub(" +", " ", clean_name(text))  # and of several spaces one is left
            ours, wanted = (unicodedata.normalize("NFC", name) for name in (self.rust("clip_name", text=text), wanted))
            self.assertEqual(ours, wanted, repr(text))

    def test_certificates(self):
        pem = Identity(self.dir / "a").pem
        raw = base64.b64decode("".join(pem.splitlines()[1:-1]))

        def wrapped(raw):
            return "-----BEGIN CERTIFICATE-----\n%s-----END CERTIFICATE-----\n" % base64.encodebytes(raw).decode()
        some = [pem, pem * 2, "", "x", pem.replace("\n", "\r\n"), "hello\n" + pem, pem + "\nbye", pem.strip(), wrapped(b""),
                pem.replace("CERTIFICATE", "PRIVATE KEY"), pem[:-30], wrapped(raw[:-1]), wrapped(raw), " " * 9000 + pem]
        whole = len(some)
        for _ in range(300):  # damaged where its shape is
            at = self.rnd.randrange(30)
            some.append(wrapped(raw[:at] + self.rnd.randbytes(1) + raw[at + 1:]))
        taken = 0
        for i, text in enumerate(some):
            try:
                want = check_cert(text)
            except ClipError:
                want = None
            try:
                got = self.rust("clip_cert", text=text)
            except ValueError:
                got = None
            taken += want is not None
            if i < whole or want is not None:  # OpenSSL also looks at parts that nobody needs
                self.assertEqual(got, want, text[:120])
        self.assertGreater(taken, 3)

    def test_devices(self):
        ours, theirs = self.dir / "linux" / "devices.json", self.dir / "python" / "devices.json"
        macs = [Identity(self.dir / str(i)) for i in range(4)]
        theirs.parent.mkdir()
        for i, mac in enumerate(macs):
            self.rust("clip_devices", path=str(ours), add=mac.pem, name=f"Mac {i}")
            Devices(theirs).add(mac.fp, f"Mac {i}", "mac", mac.pem)
        a, b = json.loads(ours.read_text()), json.loads(theirs.read_text())
        for d in a + b:
            self.assertGreater(d.pop("added"), 1e9)
        self.assertEqual(a, b)
        self.assertEqual([d["id"] for d in Devices(ours).all()], [fingerprint(m.pem) for m in macs])
        self.assertEqual(self.rust("clip_devices", path=str(theirs)), [[m.fp, f"Mac {i}", "mac"] for i, m in enumerate(macs)])

    def test_file_names(self):
        for _ in range(3000):
            path = "/" + self.text(20, LETTERS.replace("\0", ""))
            uri = file_uri(path)
            self.assertEqual(self.rust("clip_paths", text=path)[1], uri)
            # as the Python version, and some programs, write it, among other things
            odd = "# x\r\n%s\r\nhttp://x/y\n\nfile://localhost%s\nfile://else/z\n" % (uri, uri[7:])
            self.assertEqual(self.rust("clip_paths", text=odd)[0], [path, path])
            self.assertEqual([str(p) for p in paths_of(odd)], [str(Path(path))] * 2)

    def test_paths_inside(self):
        for _ in range(5000):
            text = self.text(12, "ab./\0é") if self.rnd.random() < 0.9 else "é" * self.rnd.randrange(120, 135)
            self.assertEqual(self.rust("clip_split", text=text), split_path(text), repr(text))

    def test_lists(self):
        top = self.dir / "top"
        folders = [top]
        for i in range(60):
            place = self.rnd.choice(folders) / f"{self.rnd.choice('aAzZ.é漢 -')}{i}"
            if self.rnd.random() < 0.3:
                place.mkdir(parents=True)
                folders.append(place)
            else:
                place.parent.mkdir(exist_ok=True)
                place.write_bytes(b"x" * i)
                os.utime(place, (1_600_000_000 + i, 1_600_000_000 + i))
        os.symlink("/etc", top / "link")
        os.mkfifo(top / "pipe")
        self.assertEqual(self.rust("clip_list", path=str(top)), list_inside(top))
        self.assertGreater(len(list_inside(top)), 50)


if __name__ == "__main__":
    unittest.main()
