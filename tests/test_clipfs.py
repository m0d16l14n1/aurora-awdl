# SPDX-License-Identifier: GPL-2.0-only
"""The folder that files on another device are pasted from."""

import contextlib
import errno
import hashlib
import os
from pathlib import Path
import random
import shutil
import tempfile
import threading
import time
import unittest

from aurora_awdl import clipfs
from aurora_awdl.clipfs import ClipFs, Entry
from tests.test_robust import wait_for


class Remote:
    """A file elsewhere: counts what was asked of it."""

    def __init__(self, data, delay=0.0, fail_at=None):
        self.data, self.delay, self.fail_at, self.opened, self.sent, self.closed = data, delay, fail_at, [], 0, 0

    def open(self, offset):
        self.opened.append(offset)
        remote = self

        class S:
            pos = offset

            def read(self, n):
                time.sleep(remote.delay)
                if remote.fail_at is not None and self.pos >= remote.fail_at:
                    raise OSError(errno.ECONNRESET, "gone")
                piece = remote.data[self.pos:self.pos + min(n, 65536)]
                self.pos += len(piece)
                remote.sent += len(piece)
                return piece

            def close(self):
                remote.closed += 1
        return S()

    def entry(self, name):
        return Entry(name, len(self.data), 1_700_000_000, open=self.open)


@unittest.skipUnless(clipfs.available(), "needs FUSE")
class FolderTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.fs = ClipFs(self.dir / "mnt")
        self.fs.start()
        self.addCleanup(self.fs.stop)

    def test_look_without_loading(self):
        r = Remote(bytes(5_000_000))
        [path] = self.fs.publish("one", [r.entry("a b é.bin")])
        st = path.stat()
        self.assertEqual((st.st_size, int(st.st_mtime), st.st_uid), (5_000_000, 1_700_000_000, os.getuid()))
        self.assertEqual(os.listdir(path.parent), ["a b é.bin"])
        self.assertEqual(r.opened, [])
        with self.assertRaises(OSError):
            path.write_bytes(b"x")
        with self.assertRaises(FileNotFoundError):
            (path.parent / "other").stat()

    def test_copy(self):
        data = random.Random(2).randbytes(20_000_000)
        r = Remote(data)
        [path] = self.fs.publish("one", [r.entry("big.bin")])
        shutil.copy(path, self.dir / "out")
        self.assertEqual(hashlib.sha256((self.dir / "out").read_bytes()).digest(), hashlib.sha256(data).digest())
        self.assertTrue(os.access(self.dir / "out", os.W_OK), "a pasted file is the user's")
        self.assertLessEqual(len(r.opened), 2, r.opened)
        wait_for(lambda: r.closed == len(r.opened), "the streams to be closed")

    def test_reading_here_and_there(self):
        data = random.Random(3).randbytes(12_000_000)
        r = Remote(data)
        [path] = self.fs.publish("one", [r.entry("big.bin")])
        with open(path, "rb", buffering=0) as fh:
            for at in (11_000_000, 5, 6_000_000, 11_999_990, 0):
                self.assertEqual(os.pread(fh.fileno(), 1000, at), data[at:at + 1000])

    def test_folder(self):
        inner = Remote(b"inside")
        asked = []

        def ls():
            asked.append(1)
            return [inner.entry("f.txt"), Entry("empty", is_dir=True, ls=lambda: [])] + \
                   [Remote(b"%d" % i).entry(f"n{i}") for i in range(500)]
        [path] = self.fs.publish("one", [Entry("Folder", is_dir=True, ls=ls)])
        self.assertTrue(path.is_dir())
        shutil.copytree(path, self.dir / "out")
        self.assertEqual((self.dir / "out" / "f.txt").read_bytes(), b"inside")
        self.assertEqual(len(list((self.dir / "out").iterdir())), 502)
        self.assertEqual((self.dir / "out" / "n499").read_bytes(), b"499")
        self.assertEqual(len(asked), 1)

    def test_the_other_side_goes(self):
        r = Remote(bytes(3_000_000), fail_at=1_000_000)
        [path] = self.fs.publish("one", [r.entry("big.bin")])
        with self.assertRaises(OSError):
            shutil.copy(path, self.dir / "out")
        [ok] = self.fs.publish("two", [Remote(b"fine").entry("f")])
        self.assertEqual(ok.read_bytes(), b"fine")

    def test_a_slow_one_does_not_hold_the_others(self):
        slow = Remote(bytes(10_000_000), delay=0.5)
        [a] = self.fs.publish("slow", [slow.entry("a")])
        [b] = self.fs.publish("fast", [Remote(b"quick").entry("b")])

        def read():
            with contextlib.suppress(OSError), open(a, "rb") as fh:
                fh.read(200_000)
        threading.Thread(target=read, daemon=True).start()
        time.sleep(0.1)
        t0 = time.monotonic()
        self.assertEqual(b.read_bytes(), b"quick")
        self.assertLess(time.monotonic() - t0, 0.4)

    def test_only_the_newest_stay(self):
        paths = [self.fs.publish(f"c{i}", [Remote(b"x").entry("f")])[0] for i in range(6)]
        self.assertEqual(sorted(os.listdir(self.fs.path)), ["c2", "c3", "c4", "c5"])
        self.assertEqual(paths[-1].read_bytes(), b"x")

    def test_stop_while_reading(self):
        r = Remote(bytes(50_000_000), delay=0.05)
        [path] = self.fs.publish("one", [r.entry("a")])
        ended = []

        def read():
            try:
                path.read_bytes()
            except OSError as exc:
                ended.append(exc)
        t = threading.Thread(target=read, daemon=True)
        t.start()
        wait_for(lambda: r.sent, "it to begin")
        self.fs.stop()
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertFalse(os.path.ismount(self.fs.path))

    def test_left_by_a_run_that_was_killed(self):
        other = ClipFs(self.fs.path)
        other.start()
        self.addCleanup(other.stop)
        [p] = other.publish("x", [Remote(b"y").entry("z")])
        self.assertEqual(p.read_bytes(), b"y")


if __name__ == "__main__":
    unittest.main()
