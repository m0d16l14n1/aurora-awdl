# SPDX-License-Identifier: GPL-2.0-only
"""The service in Rust against the Python version it was written after: the same questions, the same answers.

    cd service && cargo build --release --example same
    SAME_ROUNDS=20 python3 -m unittest tests.test_same

It is skipped where the probe has not been built. SAME_SEED repeats a run.
"""

import gzip
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import tempfile
import time
import unittest
import zlib

from aurora_awdl import archive, names, trust

HERE = Path(__file__).resolve().parent.parent
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", HERE / "service" / "target"))
BUILT = [p for k in ("release", "debug") if (p := TARGET / k / "examples" / "same").exists()]
PROBE = max(BUILT, key=lambda p: p.stat().st_mtime, default=None)
ROUNDS = int(os.environ.get("SAME_ROUNDS", "3"))
SEED = int(os.environ.get("SAME_SEED", random.randrange(1 << 32)))

ALPHABET = ("abcXYZ019 .-_/,'\"\t\n\r\x00\x07\x1b\x7f\x85\xa0\xadéßИжش中文字한국😀👨‍👩‍👧\u200b\u200c\u200d\u200e\u202e\u2028\u2029"
            "\u3000\ufeff\ufffd\ue000\U000f0000ﬁÅＡ①½İıſ")


class Probe:
    def __init__(self):
        self.p = subprocess.Popen([str(PROBE)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def __call__(self, op, **args):
        self.p.stdin.write(json.dumps({"op": op, **args}) + "\n")
        self.p.stdin.flush()
        answer = json.loads(self.p.stdout.readline())
        if "error" in answer:
            raise ValueError(answer["error"])
        return answer["ok"]

    def close(self):
        self.p.stdin.close()
        self.p.wait(5)
        self.p.stdout.close()


def tree(root):
    """What is below root: name -> (kind, contents, date)"""
    return {str(p.relative_to(root)): ("dir",) if p.is_dir() else ("file", p.read_bytes(), int(p.stat().st_mtime))
            for p in sorted(Path(root).rglob("*"))}


def newc(entries):
    """An SVR4 archive, which we read but never write."""
    out = bytearray()
    for name, mode, data in [*entries, ("TRAILER!!!", 0, b"")]:
        raw = name.encode() + b"\0"
        out += b"070701" + b"".join(b"%08X" % v for v in (1, mode, 0, 0, 1, 1700000000, len(data), 0, 0, 0, 0, len(raw), 0))
        out += raw
        out += b"\0" * (-len(out) % 4)
        out += data
        out += b"\0" * (-len(out) % 4)
    return bytes(out)


def odc(entries, trailer=True):
    out = bytearray()
    for i, (name, mode, data) in enumerate(entries):
        out += archive._odc_member(name, i + 1, mode, 1700000000 + i, len(data)) + data
    return bytes(out + (archive._odc_member("TRAILER!!!", 0, 0, 0, 0) if trailer else b""))


@unittest.skipUnless(PROBE, "the probe is not built")
class Same(unittest.TestCase):
    def setUp(self):
        self.rnd = random.Random(SEED)
        self.probe = Probe()
        self.addCleanup(self.probe.close)
        self.tmp = Path(tempfile.mkdtemp(prefix="same-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run(self, result=None):
        before = len(result.failures) + len(result.errors) if result else 0
        super().run(result)
        if result and len(result.failures) + len(result.errors) > before:
            print(f"SAME_SEED={SEED}")

    def text(self, most=40):
        return "".join(self.rnd.choice(ALPHABET) for _ in range(self.rnd.randrange(most)))

    def both(self, ours, op, **args):
        """The probe's answer must be ours, or both must refuse."""
        try:
            want = ours()
        except (ValueError, OSError, EOFError, zlib.error) as exc:
            with self.assertRaises(ValueError, msg=f"{op} {args}: Python says {exc}"):
                self.probe(op, **args)
            return None
        self.assertEqual(self.probe(op, **args), want, (op, args))
        return want

    def test_names(self):
        for _ in range(400 * ROUNDS):
            t = self.text(self.rnd.choice((5, 40, 300)))
            self.both(lambda: names.printable(t), "printable", text=t)
            self.both(lambda: names.shown_name(t, "nobody", 20), "shown", text=t, fallback="nobody", limit=20)
            self.both(lambda: names.clean_display_name(t), "clean_name", text=t)
            self.both(lambda: names.dns_label(t), "dns_label", text=t)
            self.both(lambda: trust.make_device_key("", "", t), "device_key", name=t)

    def test_what_a_request_says(self):
        r = self.rnd
        for _ in range(300 * ROUNDS):
            files = []
            for _ in range(r.randrange(5)):
                name = r.choice(("IMG_1.JPG", "a.txt", "b"))
                files.append({"FileName": name, "FileIsDirectory": r.random() < 0.2,
                              "FileBomPath": r.choice((f"./{name}", f"./x/{name}", f"./y/{name}", "./x", "./x/y/z", "../a", ""))})
                if r.random() < 0.8:
                    files[-1]["FileSize"] = r.choice((0, 1, 5000, 1 << 40))
            self.both(lambda: sorted(archive.ask_wrapper_dirs(files)), "wrappers", files=files)
            self.both(lambda: archive.ask_size_limit(files), "size_limit", files=files)

    def make_files(self, name):
        """A folder with all kinds of things in it"""
        r, root = self.rnd, self.tmp / name
        root.mkdir()
        made = []
        for i in range(r.randrange(1, 6)):
            kind, p = r.random(), root / r.choice((f"f{i}.txt", f"фото {i}.jpg", f".hidden{i}", f"no ending {i}", f"a.b{i}.tar.gz", "ж" * 100))
            if p.exists():
                continue
            if kind < 0.25:
                (p / "sub" / "deeper").mkdir(parents=True)
                (p / "sub" / "x.bin").write_bytes(r.randbytes(r.randrange(3000)))
                (p / "empty").mkdir()
                (p / "link").symlink_to("/etc/passwd")
            else:
                size = r.choice((0, 1, 100, 131072, 131073, 700000))
                p.write_bytes(r.randbytes(size) if kind < 0.6 else (b"text and more text\n" * (size // 19 + 1))[:size])
                os.utime(p, (1.6e9 + i, 1.6e9 + i))
            made.append(p)
        return made

    def test_what_we_send(self):
        for i in range(4 * ROUNDS):
            files = self.make_files(f"a{i}") + self.make_files(f"b{i}")
            args = [str(p) for p in files]
            self.both(lambda: archive.share_names(files), "share_names", paths=args)
            self.both(lambda: archive.total_paths_size(files), "total", paths=args)
            self.both(lambda: archive.check_sendable(files), "total", paths=args)
            for p in files:
                self.both(lambda: archive.uti_for_path(p), "uti", path=str(p))
            packed = self.tmp / f"packed{i}"
            raw = self.probe("pack", paths=args, to=str(packed))
            want = b"".join(archive.iter_cpio_odc_chunks(files))
            self.assertEqual(raw, len(want))
            self.assertEqual(archive.decode_upload_body(packed.read_bytes()), want)
        self.both(lambda: archive.check_sendable([Path("/dev/null")]), "total", paths=["/dev/null"])
        self.both(lambda: archive.check_sendable([Path("/nowhere")]), "total", paths=["/nowhere"])

    def unpack_both(self, body, encoding="", wrappers=(), step=None, limit=archive.DEFAULT_MAX_EXTRACT_BYTES, before=(),
                    damaged=False):
        """Unpack in both; the folders must look the same afterwards."""
        outs = []
        for who in ("python", "rust"):
            to = self.tmp / f"{who}{time.monotonic_ns()}"
            to.mkdir()
            for name in before:
                (to / name).write_text("was here")
                os.utime(to / name, (1.5e9, 1.5e9))
            step_ = step or self.rnd.choice((1, 7, 100, 4096, 1 << 20))
            if damaged and who == "python":
                step_ = 1  # it must see the end of the archive before a wrong checksum after it
            if len(body) > 20000:
                step_ = max(step_, 1000)
            try:
                if who == "python":
                    x = archive.StreamingArchiveExtractor(to, encoding, limit, wrapper_dirs=wrappers)
                    try:
                        for i in range(0, len(body), step_):
                            if x.feed(body[i:i + step_]):
                                break
                        files, size = x.finish(), x.extracted_bytes
                    except Exception:
                        x.abort()
                        raise
                else:
                    (self.tmp / "body").write_bytes(body)
                    a = self.probe("unpack", to=str(to), encoding=encoding, wrappers=list(wrappers), step=step_, max=limit,
                                   **{"from": str(self.tmp / "body")})
                    files, size = a["files"], a["bytes"]
                outs.append(([str(Path(f).relative_to(to)) for f in files], size, tree(to)))
            except (ValueError, OSError, EOFError, zlib.error):
                outs.append(("refused", 0, tree(to)))
        self.assertEqual(outs[0], outs[1])
        return outs[1]

    def packings(self, cpio):
        yield cpio, ""
        yield gzip.compress(cpio), ""
        yield archive.frame_zlib(cpio), ""
        yield archive.frame_zlib(cpio, 777), ""
        yield zlib.compress(cpio), ""
        half = len(cpio) // 2
        yield zlib.compress(cpio[:half]) + zlib.compress(cpio[half:]), ""
        yield gzip.compress(cpio), "gzip"
        yield zlib.compress(cpio), "deflate"
        raw = zlib.compressobj(wbits=-15)
        yield raw.compress(cpio) + raw.flush(), "deflate"
        yield gzip.compress(archive.frame_zlib(cpio)), "x-gzip"
        # One stream cut into frames
        z = zlib.compress(cpio)
        yield b"".join(len(z[i:i + 500]).to_bytes(4, "big") + z[i:i + 500] for i in range(0, len(z), 500)), ""

    def test_what_we_get(self):
        for i in range(2 * ROUNDS):
            files = self.make_files(f"c{i}")
            cpio = b"".join(archive.iter_cpio_odc_chunks(files))
            for body, enc in self.packings(cpio):
                got = self.unpack_both(body, enc)
                self.assertNotEqual(got[0], "refused")
            self.unpack_both(cpio, before=[files[0].name])

    def test_senders_that_never_end_the_body(self):
        """The archive is whole, its stream is not: the answer must not wait for the rest."""
        F = 0o100644
        for n in (0, 1, 900, 70000, 1 << 20):
            cpio = odc([("a.bin", F, self.rnd.randbytes(n)), ("b.txt", F, b"text " * n)])
            for wbits, enc in ((31, ""), (31, "gzip"), (15, ""), (15, "deflate"), (-15, "deflate")):
                z = zlib.compressobj(wbits=wbits)
                body = z.compress(cpio) + z.flush(zlib.Z_SYNC_FLUSH)
                self.assertNotEqual(self.unpack_both(body, enc)[0], "refused")
                (self.tmp / "body").write_bytes(body)
                to = self.tmp / f"w{time.monotonic_ns()}"
                to.mkdir()
                a = self.probe("unpack", to=str(to), encoding=enc, wrappers=[], step=1 << 20, max=1 << 30,
                               **{"from": str(self.tmp / "body")})
                self.assertTrue(a["whole"], (n, wbits, enc))

    def test_strange_archives(self):
        F, D = 0o100644, 0o040755
        wrapper = "PHMediaFormatConversionRequest-01234567-89AB-CDEF-0123-456789ABCDEF"
        lists = [
            [("./a", F, b"1"), ("./a", F, b"2"), ("a", F, b"3")],
            [("./d", D, b""), ("./d/x", F, b"1"), ("./d/x", F, b"2")],
            [("d/e/f", F, b"without its folders")],
            [("NSIRD_AirDrop_abc123/x.jpg", F, b"1"), (f"{wrapper}/y.jpg", F, b"2"), (wrapper, D, b"")],
            [("mine/x.jpg", F, b"1"), ("mine", D, b"")],
            [("../a", F, b"1")], [("/etc/x", F, b"1")], [("a/../../b", F, b"1")], [("..", D, b"")],
            [("a//b/./c", F, b"1")], [(".", D, b""), ("./", D, b""), ("./././x", F, b"1")],
            [("link", 0o120777, b"/etc/passwd"), ("ok", F, b"1")],
            [("d", D, b""), ("d/link", 0o120777, b"/"), ("d/link/x", F, b"1")],
            [("fifo", 0o010644, b"")], [("dev", 0o020644, b"")],
            [("._x", F, b"resource fork"), ("x", F, b"1")],
            [("ж" * 250 + ".jpeg", F, b"1"), ("😀" * 100, F, b"2"), ("x" * 300 + "." + "y" * 60, F, b"3")],
            [("noending.", F, b"1"), ("noending.", F, b"2"), (".x", F, b"1"), (".x", F, b"2")],
            [("mode0", 0, b"1"), ("perm.txt", 0o644, b"2")], [("socket", 0o140644, b"")], [],
        ]
        for entries in lists:
            for body in (odc(entries), newc(entries), odc(entries, trailer=False)):
                self.unpack_both(body, wrappers=("mine",))
                self.unpack_both(archive.frame_zlib(body), wrappers=("mine",), step=1)
        self.unpack_both(odc([("big", F, b"x" * 1000)]), limit=999)
        self.unpack_both(odc([("big", F, b"x" * 1000)]), limit=1000)
        self.unpack_both(b"")
        self.unpack_both(b"0707")

    def test_damaged(self):
        """Whatever arrives: the same files or the same refusal, and nothing left behind."""
        r = self.rnd
        good = odc([("./d", 0o040755, b""), ("./d/x", 0o100644, b"text " * 300), ("./y.txt", 0o100644, r.randbytes(900))])
        bodies = [b for b, enc in self.packings(good) if not enc]
        for _ in range(150 * ROUNDS):
            body = bytearray(r.choice(bodies))
            for _ in range(r.randrange(1, 4)):
                at = r.randrange(len(body))
                if r.random() < 0.3:
                    del body[at:]
                    break
                body[at] = r.randrange(256)
            if body:
                self.unpack_both(bytes(body), damaged=True)


if __name__ == "__main__":
    unittest.main()
