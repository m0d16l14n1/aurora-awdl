# SPDX-License-Identifier: GPL-2.0-only
"""The macOS helper, without macOS: its pasteboard code against objects that answer the same messages, how it
finds computers, its installer, and what it needs being there. Only a Mac can show that the real ones do."""

import ctypes
import importlib.util
import os
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile
import unittest

from tests.tools import ROOT

spec = importlib.util.spec_from_file_location("helper", ROOT / "mac" / "aurora-clip.py")
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
HTML, PNG, RTF, TEXT = helper.HTML, helper.PNG, helper.RTF, helper.TEXT
ID, INT, UINT, STR, BOOL = helper.ID, helper.INT, helper.UINT, helper.STR, helper.BOOL

# selector -> (types of the arguments, type of the answer), from Apple's headers
SIGNATURES = {
    "generalPasteboard": ((), ID), "changeCount": ((), INT), "types": ((), ID), "clearContents": ((), INT),
    "dataForType:": ((ID,), ID), "setData:forType:": ((ID, ID), BOOL), "writeObjects:": ((ID,), BOOL),
    "readObjectsForClasses:options:": ((ID, ID), ID), "stringWithUTF8String:": ((STR,), ID),
    "UTF8String": ((), STR), "length": ((), UINT), "bytes": ((), ctypes.c_void_p),
    "dataWithBytes:length:": ((STR, UINT), ID), "count": ((), UINT), "objectAtIndex:": ((UINT,), ID),
    "arrayWithObject:": ((ID,), ID), "array": ((), ID), "addObject:": ((ID,), None), "numberWithBool:": ((BOOL,), ID),
    "dictionaryWithObject:forKey:": ((ID, ID), ID), "dictionary": ((), ID), "fileURLWithPath:": ((ID,), ID),
    "filePathURL": ((), ID), "path": ((), ID), "imageRepWithData:": ((ID,), ID),
    "representationUsingType:properties:": ((UINT, ID), ID),
}


class FakeObjC:
    """Objects are numbers, as they are for the real one, and nil is None."""

    def __init__(self):
        self.objects, self.pools = {}, 0
        self.count, self.board = 7, {}  # uti -> bytes, or a list of paths
        self.pasteboard = self.new("pasteboard")

    def new(self, value):
        self.objects[len(self.objects) + 1000] = value
        return len(self.objects) + 999

    def cls(self, name):
        return self.new(("class", name))

    def constant(self, name):
        return self.new(name)

    def pool(self):
        fake = self

        class Pool:
            def __enter__(self):
                fake.pools += 1

            def __exit__(self, *_exc):
                fake.pools -= 1
        return Pool()

    def send(self, obj, selector, *args, ret=ID):
        assert self.pools > 0, "without a pool everything leaks"
        types, answer = SIGNATURES[selector]
        assert tuple(t for t, _v in args) == types, selector
        assert ret is answer, selector
        assert selector.count(":") == len(args), selector
        me, a = self.objects[obj], [self.objects[v] if t is ID else v for t, v in args]
        if isinstance(me, tuple):
            made = {("NSPasteboard", "generalPasteboard"): lambda: self.pasteboard,
                    ("NSString", "stringWithUTF8String:"): lambda: self.new(a[0].decode()),
                    ("NSData", "dataWithBytes:length:"): lambda: self.new(a[0][:a[1]]),
                    ("NSArray", "arrayWithObject:"): lambda: self.new([args[0][1]]),
                    ("NSMutableArray", "array"): lambda: self.new([]),
                    ("NSNumber", "numberWithBool:"): lambda: self.new(a[0]),
                    ("NSDictionary", "dictionary"): lambda: self.new({}),
                    ("NSDictionary", "dictionaryWithObject:forKey:"): lambda: self.new({a[1]: a[0]}),
                    ("NSURL", "fileURLWithPath:"): lambda: self.new(Path(a[0])),
                    ("NSBitmapImageRep", "imageRepWithData:"): lambda: self.new({"tiff": a[0]})}
            return made[me[1], selector]()
        if me == "pasteboard":
            return getattr(self, "pb_" + selector.replace(":", "_"))(*a)
        if isinstance(me, list):
            return {"count": lambda: len(me), "objectAtIndex:": lambda: me[a[0]],
                    "addObject:": lambda: me.append(args[0][1])}[selector]()
        if isinstance(me, bytes):
            self.keep = ctypes.create_string_buffer(me, len(me))
            return len(me) if selector == "length" else ctypes.addressof(self.keep)
        if isinstance(me, Path):
            return obj if selector == "filePathURL" else self.new(str(me))
        if isinstance(me, dict) and selector == "representationUsingType:properties:":
            assert a == [4, {}]
            return self.new(b"png of " + me["tiff"])
        assert isinstance(me, str) and selector == "UTF8String", (me, selector)
        return me.encode()

    def copy(self, board):
        self.board, self.count = dict(board), self.count + 1

    def pb_changeCount(self):
        return self.count

    def pb_clearContents(self):
        self.copy({})
        return self.count

    def pb_types(self):
        return self.new([self.new(t) for t in self.board]) if self.board else None

    def pb_dataForType_(self, uti):
        return self.new(self.board[uti]) if isinstance(self.board.get(uti), bytes) else None

    def pb_setData_forType_(self, raw, uti):
        self.board[uti] = raw
        return True

    def pb_writeObjects_(self, urls):
        self.board["public.file-url"] = [self.objects[u] for u in urls]
        return True

    def pb_readObjectsForClasses_options_(self, classes, options):
        assert [self.objects[c] for c in classes] == [("class", "NSURL")]
        assert options == {"NSPasteboardURLReadingFileURLsOnlyKey": True}
        return self.new([self.new(Path(p)) for p in self.board.get("public.file-url", [])])


class BoardTests(unittest.TestCase):
    def setUp(self):
        self.o = FakeObjC()
        self.o.copy({"public.utf8-plain-text": b"from before"})
        self.board = helper.MacBoard(self.o)

    def test_text_and_pictures(self):
        self.assertIsNone(self.board.news())
        self.o.copy({"public.utf8-plain-text": "héllo\0".encode(), "public.html": b"<b>", "public.rtf": b"{}",
                     "com.apple.x": b"?", "public.png": b"PNG"})
        copy = self.board.news()
        self.assertEqual(copy.data, {TEXT: "héllo\0".encode(), HTML: b"<b>", RTF: b"{}"})
        self.assertEqual(copy.read(PNG), b"PNG")
        self.assertIsNone(self.board.news())
        self.o.copy({"public.tiff": b"TIFF"})
        copy = self.board.news()
        self.assertEqual((copy.data, copy.read(PNG)), ({}, b"png of TIFF"))
        self.o.copy({"public.html": b"<b>"})
        self.assertFalse(self.board.news())
        with self.assertRaises(LookupError):
            copy.read(PNG)
        self.assertEqual(self.o.pools, 0)

    def test_files(self):
        self.o.copy({"public.file-url": [__file__, "/nowhere"], "public.utf8-plain-text": b"names"})
        copy = self.board.news()
        self.assertEqual((copy.files, copy.data), ([Path(__file__)], {}))

    def test_secrets(self):
        for mark in helper.SECRET:
            self.o.copy({"public.utf8-plain-text": b"pw", mark: b""})
            copy = self.board.news()
            self.assertTrue(copy is not None and not copy)
        self.o.copy({})
        self.assertFalse(self.board.news())

    def test_put(self):
        self.board.put({TEXT: b"x", HTML: "<i>ü".encode()}, [])
        self.assertEqual(self.o.board, {"public.utf8-plain-text": b"x", helper.MARK: b"1",
                                        "public.html": '<meta charset="utf-8"><i>ü'.encode()})
        self.assertIsNone(self.board.news(), "that was us")
        self.board.put({}, [Path("/a b"), Path("/ü")])
        self.assertEqual(self.o.board["public.file-url"], [Path("/a b"), Path("/ü")])
        self.o.count += 1  # another program touched it, and left our mark
        self.assertIsNone(self.board.news())
        self.assertEqual(helper._html("ü".encode("utf-16")), '<meta charset="utf-8">ü'.encode())
        self.assertEqual(helper._html(b"<meta CHARSET=utf-8>x"), b"<meta CHARSET=utf-8>x")


class FindTests(unittest.TestCase):
    KIND = "_aurora-clip._tcp.local."

    def packet(self, *records, flags=0x8400, questions=0):
        """Names after the first are written as pointers to it, which stands in the first record."""
        out = struct.pack("!6H", 0, flags, questions, 1, 0, len(records) - 1)
        for name, what, ttl, data in records:
            out += name + struct.pack("!2HIH", what, 1, ttl, len(data)) + data
        return out

    def test_an_answer(self):
        from aurora_clip.mdns import services
        kind = b"\x0c_Aurora-Clip\x04_tcp\x05local\0"  # at 12
        name = b"\x05Ab.12\xc0\x0c"  # at 49: kind has 25 bytes and the head of a record 10, in it the PTR's data
        at = 12 + len(kind) + 10
        me, host = struct.pack("!H", 0xC000 | at), b"\x04desk\xc0" + bytes([12 + 18])
        ptr = (kind, 12, 120, name)
        srv, txt = (me, 33, 120, struct.pack("!3H", 0, 0, 8774) + host), (me, 16, 120, b"\x06pair=1\x07name=\xc3\xa9\x01x\0\x06pair=2")
        a = (host, 1, 120, bytes([10, 9, 0, 1]))
        (s,) = services(self.packet(ptr, srv, txt, a), self.KIND)
        self.assertEqual((s.name, s.port, s.ipv4, s.txt), ("Ab.12", 8774, "10.9.0.1", {"pair": "1", "name": "é", "x": ""}))
        (s,) = services(self.packet(ptr, srv), self.KIND)
        self.assertEqual((s.ipv4, s.txt), ("", {}))
        gone = (me, 33, 0, srv[3])
        for other in (self.packet(ptr, gone, txt, a), self.packet(ptr, txt, a), self.packet(ptr, srv, flags=0),
                      self.packet(ptr, srv, questions=9), b"", b"\0" * 12):
            self.assertEqual(services(other, self.KIND), [])
        self.assertEqual(services(self.packet(ptr, srv), "_other._tcp.local."), [])
        whole = self.packet(ptr, srv, txt, a)
        dice = random.Random(1)
        for n in range(20000):  # it comes to an end, and does not fall over
            broken = bytearray(whole[:dice.randrange(len(whole) + 1)])
            for _ in range(dice.randrange(4) if broken else 0):
                broken[dice.randrange(len(broken))] = dice.choice((0, 0xC0, 0xFF, dice.randrange(256)))
            services(bytes(broken), self.KIND)
        self.assertEqual(services(struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + b"\xc0\x0c" + b"\0" * 20, self.KIND), [])

    def test_the_question(self):
        from aurora_clip.mdns import query
        self.assertEqual(query(self.KIND).hex(), "000000000001000000000000" + "0c5f6175726f72612d636c6970" "045f746370" "056c6f63616c" "00" "000c" "8001")


class InstallTests(unittest.TestCase):
    SCRIPT = ROOT / "mac" / "install.sh"

    def run_it(self, tmp, *args, uname="Darwin", curl=None):
        """With stand-ins for what only a Mac has. curl: as if the script came through a pipe."""
        home, tools = Path(tmp) / "home", Path(tmp) / "bin"
        for d in (home, tools):
            d.mkdir(exist_ok=True)
        for name, text in {"curl": curl or "exit 1", "sleep": "exit 0", "uname": f"echo {uname}", "xcode-select": "exit 0",
                           "launchctl": f'if [ "$1" = print ]; then [ ! -e {tmp}/asked ] && touch {tmp}/asked; exit; fi\n'
                                        f'echo "$@" >> {tmp}/launchctl'}.items():
            (tools / name).write_text(f"#!/bin/sh\n{text}\n")
            (tools / name).chmod(0o755)
        return subprocess.run([os.environ.get("AWDL_TEST_BASH", "bash"), *(["-s", "--"] if curl else [str(self.SCRIPT)]), *args], capture_output=True,
                              text=True, timeout=30, input=self.SCRIPT.read_text() if curl else "", cwd=tmp,
                              env={"HOME": str(home), "PATH": f"{tools}:/usr/bin:/bin"}), home

    def test_install_and_remove(self):
        with tempfile.TemporaryDirectory() as tmp:
            res, home = self.run_it(tmp, "--no-pair")
            self.assertEqual((res.returncode, res.stderr), (0, ""))
            lib = home / ".local/share/aurora-clip"
            # everything that it imports is there: this runs only what was installed
            res2 = subprocess.run(["python3", "-I", str(lib / "mac/aurora-clip.py"), "status"], capture_output=True,
                                  text=True, env={"HOME": str(home)}, timeout=30)
            self.assertEqual((res2.stdout, res2.stderr), ("Not paired with any computer yet: aurora-clip.py pair\n", ""))
            import plistlib
            plist = plistlib.loads((home / "Library/LaunchAgents/org.aurora.clip.plist").read_bytes())
            self.assertEqual(plist["ProgramArguments"], ["/usr/bin/python3", "-u", str(lib / "mac/aurora-clip.py"), "run"])
            self.assertTrue(plist["KeepAlive"] and plist["RunAtLoad"])
            self.assertRegex((Path(tmp) / "launchctl").read_text(), r"bootout gui/\d+/org.aurora.clip\nbootstrap gui/\d+ ")
            res, home = self.run_it(tmp, "--uninstall")
            self.assertEqual(res.returncode, 0)
            self.assertEqual([p for p in home.rglob("*") if p.is_file()], [])

    def test_a_bad_connection(self):
        """Every file comes at the second attempt."""
        get = (f'for a; do case "$a" in https:*) url=$a;; esac; out=$a; done; n=$(basename "$out")\n'
               f'echo "$url" >> {{tmp}}/urls; [ $(grep -c "/$n$" {{tmp}}/urls) = 2 ] || exit 35\n'
               f'cp "{ROOT}/${{{{url#*/main/}}}}" "$out"')
        with tempfile.TemporaryDirectory() as tmp:
            res, home = self.run_it(tmp, "--no-pair", curl=get.format(tmp=tmp))
            self.assertEqual((res.returncode, res.stderr), (0, ""))
            lib = home / ".local/share/aurora-clip"
            for f in ("mac/aurora_clip/__init__.py", "mac/aurora_clip/mdns.py", "mac/aurora-clip.py"):
                self.assertEqual((lib / f).read_bytes(), (ROOT / f).read_bytes())

    def test_no_connection(self):
        """What is installed already goes on running."""
        with tempfile.TemporaryDirectory() as tmp:
            res, home = self.run_it(tmp, "--no-pair", curl="exit 35")
            self.assertEqual(res.returncode, 1)
            self.assertIn("Nothing was changed", res.stderr)
            self.assertEqual(list(home.iterdir()), [])
            self.assertFalse((Path(tmp) / "launchctl").exists())

    def test_for_the_bash_of_a_mac(self):
        """3.2 does not expand {a,b} in an array after "local": all of it is one word there. With such a bash in
        AWDL_TEST_BASH the other tests here find that too."""
        self.assertNotRegex(self.SCRIPT.read_text(), r"(?m)^\s*(local|declare|readonly|export)\b.*=\(.*\{")

    def test_not_a_mac(self):
        with tempfile.TemporaryDirectory() as tmp:
            res, home = self.run_it(tmp, uname="Linux")
            self.assertEqual((res.returncode, list(home.iterdir())), (1, []))

    def test_nothing_new_for_an_old_python(self):
        """Python 3.9 has no match, and no X | Y outside of annotations."""
        for name in [ROOT / "mac/aurora-clip.py", *(ROOT / "mac/aurora_clip").glob("[!_]*.py")]:
            text = name.read_text()
            compile(text, name, "exec", dont_inherit=True)
            self.assertIn("from __future__ import annotations", text)
            self.assertIsNone(re.search(r"^\s*match .*:$|slots=True|zip\(.*strict=|except\*", text, re.M), name)


if __name__ == "__main__":
    unittest.main()
