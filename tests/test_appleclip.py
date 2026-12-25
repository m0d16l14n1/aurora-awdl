# SPDX-License-Identifier: GPL-2.0-only
"""The Apple clipboard receiver against made-up devices: which copy reaches the clipboard, and when not."""

import base64
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from aurora_awdl import appleclip
from aurora_awdl.appleclip import AppleClipboard, Endpoint, generation, import_identity, look_up_setup, read_copy
from aurora_awdl.clipdata import GNOME_FILES, URI_LIST, Shelf, files_content, paths_of
from aurora_awdl.companion import bulk, discovery, protocol
from aurora_awdl.companion.crypto import opack_encode
from aurora_awdl.companion.pasteboard import parse_pasteboard_archive
from aurora_awdl.wlclip import SECRET_MIME, ClipboardError, Selection
from tests.companion._support import bulk_descriptor, inline_text, pasteboard_archive
from tests.test_robust import wait_for

MAC = Endpoint("192.0.2.7", 49152, "", "Studio", "studio.local")
MAC_AWDL = Endpoint("fe80::7", 49152, "awdl0", "CLink-1", "c.local")
PHONE = Endpoint("fe80::9", 50001, "awdl0", "Phone", "phone.local")
TV = Endpoint("192.0.2.8", 49153, "", "TV", "tv.local")


def text_pb(text):
    return parse_pasteboard_archive(inline_text(text))


def board(*items):
    """[{uti: bytes}, ...] as the device sends it."""
    extra, table = b"", []
    for item in items:
        types = {}
        for uti, raw in item.items():
            types[uti] = {"offset": len(extra), "size": len(raw)}
            extra += raw
        table.append(types)
    return parse_pasteboard_archive(pasteboard_archive(table, extra=extra))


class FakeClip:
    def __init__(self):
        self.content, self.broken, self.count, self.serial = {}, False, 0, 0

    def selection(self):
        return Selection(self.serial, tuple(self.content), self.serial)

    def offer(self, content, on_gone=None):
        if self.broken:
            raise ClipboardError("gone")
        self.content, self.count, self.serial = dict(content), self.count + 1, self.serial + 1
        return "t"

    def read_text(self, sel, limit=0):
        raw = self.content.get("text/plain")
        return None if raw is None else raw.decode()

    def is_secret(self, sel):
        return False

    def copy_here(self, hub, text):
        self.content, self.serial = {"text/plain": text.encode()}, self.serial + 1
        hub.local_change(self.selection())

    @property
    def text(self):
        return self.read_text(None)


class FakeDevice:
    """What answers at one or more endpoints."""

    def __init__(self, name, pb=None):
        self.name, self.pb, self.error, self.asked, self.open = name, pb, None, 0, 0

    def connect(self, ep, _ident):
        if self.error:
            raise self.error
        self.open += 1
        dev = self

        class S:
            peer_name = dev.name

            def recycle_needed(self):
                return False

            def payload_request(self, should_stop=None):
                if dev.error:
                    raise dev.error
                dev.asked += 1
                return {}, dev.pb

            def close(self):
                dev.open -= 1
        return S()


def identity_files(folder, certificate=False):
    folder.mkdir(parents=True, exist_ok=True)
    opack = opack_encode({"edSK": bytes(range(32)), "edPK": bytes(32), "dIRK": bytes(16)})
    (folder / "rapport_identity.json").write_text(json.dumps([{"data": base64.b64encode(opack).decode()}]))
    (folder / "rapport_ids.json").write_text(json.dumps({"idsDeviceID": "00000000-0000-0000-0000-000000000000"}))
    if certificate:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-subj", "/CN=test", "-days", "30", "-keyout", str(folder / "key.pem"),
                        "-out", str(folder / "certificate.pem")], check=True, capture_output=True)


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        identity_files(self.dir / "id")
        for name, value in (("POLL_ACTIVE", 0.01), ("POLL_IDLE", 0.01), ("SCAN_NONE", 0.05), ("SCAN_SOME", 0.05),
                            ("FETCH_RETRY", 0.02), ("backoff_delay", lambda n: 0.01)):
            p = mock.patch.object(appleclip, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.clip, self.net, self.said, self.copies = FakeClip(), {}, [], []
        self.fetched = []
        self.hub = AppleClipboard(
            self.dir / "id", self.clip, self.dir / "shelf", finder=lambda: list(self.net),
            connect=lambda ep, i: self.net[ep].connect(ep, i), fetch=self.fetch,
            on_notice=self.said.append, on_copy=lambda *a: self.copies.append(a))
        self.addCleanup(self.hub.stop)

    def fetch(self, pb, **kw):
        self.fetched.append(kw)
        return self.payload(kw["download_dir"])

    def settle(self, *devices):
        """Until each device was asked twice more: what it had then is dealt with."""
        for d in devices:
            n = d.asked
            wait_for(lambda: d.asked >= n + 2, "two questions")

    def test_copies_arrive(self):
        mac = self.net[MAC] = FakeDevice("My Mac", text_pb("one"))
        self.assertTrue(self.hub.start())
        wait_for(lambda: self.clip.text == "one", "the copy")
        self.assertEqual(self.copies, [("My Mac", "text")])
        self.settle(mac)
        self.assertEqual(self.clip.count, 1)
        mac.pb = text_pb("two")
        wait_for(lambda: self.clip.text == "two", "the next copy")
        self.assertEqual(self.hub.devices(), [{"name": "My Mac", "state": "connected", "over": "network"}])
        self.assertIn("From My Mac", self.hub.status())
        self.hub.stop()
        self.assertEqual(mac.open, 0)

    def test_an_old_copy_does_not_replace_a_newer_one_from_here(self):
        self.clip.copy_here(self.hub, "mine")
        mac = self.net[MAC] = FakeDevice("My Mac", text_pb("old"))
        self.hub.start()
        wait_for(lambda: self.hub.devices(), "the device")
        self.settle(mac)
        self.assertEqual(self.clip.text, "mine")
        mac.pb = text_pb("new")
        wait_for(lambda: self.clip.text == "new", "a copy made while we listened")

    def test_a_hint_says_that_it_is_new(self):
        self.clip.copy_here(self.hub, "mine")
        self.hub.start()
        self.hub.hint()
        self.net[MAC] = FakeDevice("My Mac", text_pb("just now"))
        wait_for(lambda: self.clip.text == "just now", "the copy")

    def test_a_phone_that_was_locked(self):
        phone = self.net[PHONE] = FakeDevice("Phone", text_pb("one"))
        self.hub.start()
        wait_for(lambda: self.clip.text == "one", "the copy")
        phone.error = protocol.PeerGone("locked")
        wait_for(lambda: not self.hub.devices(), "it to leave")
        self.clip.copy_here(self.hub, "mine")
        phone.error = None
        wait_for(lambda: self.hub.devices(), "it to come back")
        self.settle(phone)
        self.assertEqual(self.clip.text, "mine")
        phone.pb = text_pb("two")
        wait_for(lambda: self.clip.text == "two", "the next copy")

    def test_devices_of_others(self):
        tv, mac = FakeDevice("TV"), FakeDevice("My Mac", text_pb("hello"))
        tv.error = protocol.AuthFailed("no")
        tries = []
        tv.connect = lambda ep, i: (tries.append(1), (_ for _ in ()).throw(tv.error))
        self.net.update({TV: tv, MAC: mac})
        self.hub.start()
        wait_for(lambda: self.clip.text == "hello", "the copy")
        time.sleep(0.3)
        self.assertEqual(len(tries), 1)
        self.assertEqual([d["name"] for d in self.hub.devices()], ["My Mac"])

    def test_one_mac_found_twice(self):
        mac = FakeDevice("My Mac", text_pb("hello"))
        self.net[MAC_AWDL] = mac
        self.hub.start()
        wait_for(lambda: self.hub.devices(), "the device")
        self.net[MAC] = mac
        wait_for(lambda: [d["over"] for d in self.hub.devices()] == ["network"], "the better way")
        wait_for(lambda: mac.open == 1, "one connection")
        self.settle(mac)
        self.assertEqual((mac.open, self.clip.count), (1, 1))

    def test_what_we_sent_does_not_come_back(self):
        mac = self.net[MAC] = FakeDevice("My Mac", None)
        self.hub.start()
        wait_for(lambda: self.hub.devices(), "the device")
        self.clip.copy_here(self.hub, "from here")
        mac.pb = text_pb("from here")
        self.settle(mac)
        self.assertEqual(self.clip.count, 0)

    def test_clipboard_that_is_away_for_a_moment(self):
        self.clip.broken = True
        mac = self.net[MAC] = FakeDevice("My Mac", text_pb("one"))
        self.hub.start()
        self.settle(mac) if self.hub.devices() else wait_for(lambda: mac.asked > 2, "questions")
        self.clip.broken = False
        wait_for(lambda: self.clip.text == "one", "the copy")

    BULK = staticmethod(lambda size=5000: parse_pasteboard_archive(pasteboard_archive(
        [{"public.file-url": {"offset": 0, "size": 20, "uuid": {"NS.uuidbytes": bytes(range(16))}}}],
        extra=bulk_descriptor(), data_size=size)))

    def payload(self, folder):
        path = Path(folder) / "a b.txt"
        path.write_text("content")
        wrapper = {"items": [{"types": {"public.file-url": {"offset": 0, "size": 12}}}]}
        return bulk.Payload(wrapper, b"file:///x/ab", [bulk.LandedFile("a b.txt", str(path), 7, "0" * 64)])

    def with_certificate(self):
        identity_files(self.dir / "id", certificate=True)

    def test_a_file(self):
        self.with_certificate()
        self.net[MAC] = FakeDevice("My Mac", self.BULK())
        self.hub.start()
        wait_for(lambda: self.clip.count, "the file")
        paths = paths_of(self.clip.content[URI_LIST])
        self.assertEqual([p.read_text() for p in paths], ["content"])
        self.assertTrue(self.clip.content[GNOME_FILES].startswith(b"copy\nfile:///"))
        self.assertEqual(self.copies, [("My Mac", "a b.txt")])
        self.assertIsNone(self.fetched[0]["iface"])

    def test_fetching_again(self):
        self.with_certificate()
        mac = self.net[MAC] = FakeDevice("My Mac", self.BULK())
        good, errors = self.payload, [bulk.BulkError("broke"), bulk.BulkError("broke")]
        self.payload = lambda d: (_ for _ in ()).throw(errors.pop()) if errors else good(d)
        self.hub.start()
        wait_for(lambda: self.clip.count, "the file at the third try")
        mac.pb, self.payload = self.BULK(6000), lambda d: (_ for _ in ()).throw(bulk.BulkError("broke"))
        wait_for(lambda: self.said, "word of it")
        time.sleep(0.2)
        self.assertEqual((len(self.fetched), len(self.said)), (6, 1))

    def test_what_is_not_fetched(self):
        mac = self.net[MAC] = FakeDevice("My Mac", self.BULK())
        self.hub.start()
        wait_for(lambda: self.said, "word of the certificate")
        self.assertIn("certificate", self.said[0])
        self.assertIn("Only text", self.hub.status())
        self.hub.stop()
        self.with_certificate()
        mac.pb = self.BULK(appleclip.MAX_FETCH + 1)
        self.hub.start()
        wait_for(lambda: len(self.said) == 2, "word of the size")
        self.assertIn("too large", self.said[1])
        self.assertEqual((self.fetched, self.clip.count), ([], 0))

    def test_not_set_up(self):
        hub = AppleClipboard(self.dir / "none", self.clip, self.dir / "shelf")
        self.assertFalse(hub.start())
        self.assertEqual(hub.status(), "Not set up")
        hub.hint()
        hub.stop()


class CopyTests(unittest.TestCase):
    def test_text_with_looks(self):
        got = read_copy(board({"public.utf8-plain-text": "hé".encode(), "public.html": b"<b>h</b>", "public.rtf": b"{r}"}))
        self.assertEqual(got.text, "hé")
        self.assertEqual(got.content["text/html"], b"<b>h</b>")
        self.assertEqual(got.content["text/rtf"], b"{r}")
        self.assertEqual(got.content["text/plain;charset=utf-8"], "hé".encode())

    def test_other_text(self):
        self.assertEqual(read_copy(board({"public.utf16-plain-text": "hé".encode("utf-16-le")})).text, "hé")
        self.assertEqual(read_copy(board({"public.utf16-plain-text": "hé".encode("utf-16")})).text, "hé")
        two = read_copy(board({"public.utf8-plain-text": b"a", "public.html": b"a"}, {"public.utf8-plain-text": b"b"}))
        self.assertEqual(two.text, "a\nb")
        self.assertNotIn("text/html", two.content)

    def test_picture(self):
        got = read_copy(board({"public.tiff": b"II", "public.png": b"P"}))
        self.assertEqual((got.what, got.content), ("picture", {"image/png": b"P"}))
        only = read_copy(board({"public.tiff": b"II"}))
        self.assertEqual(only.content["image/tiff"], b"II")
        with self.assertRaises(Exception):
            only.content["image/png"]()

    def test_passwords_are_marked(self):
        got = read_copy(board({"public.utf8-plain-text": b"pw", "org.nspasteboard.ConcealedType": b"x"}))
        self.assertEqual(got.content[SECRET_MIME], b"secret")

    def test_nothing_for_us(self):
        self.assertIsNone(read_copy(board({"com.example.private": b"x"})))
        self.assertIsNone(read_copy(board({"public.file-url": b"file:///Users/x/y"})))
        self.assertEqual(generation(None), "")
        self.assertEqual(generation(parse_pasteboard_archive(pasteboard_archive(null_root=True))), "")

    def test_the_same_copy(self):
        self.assertEqual(generation(text_pb("a")), generation(text_pb("a")))
        self.assertNotEqual(generation(text_pb("a")), generation(text_pb("b")))


class SetupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def test_import(self):
        identity_files(self.dir / "from" / "sub")
        self.assertEqual(import_identity(self.dir / "from", self.dir / "id"), "text")
        self.assertEqual((self.dir / "id" / "rapport_ids.json").stat().st_mode & 0o777, 0o600)
        self.assertFalse(look_up_setup(self.dir / "id").files)
        identity_files(self.dir / "from", certificate=True)
        self.assertIn("files", import_identity(self.dir / "from", self.dir / "id"))
        self.assertTrue(look_up_setup(self.dir / "id").files)

    def test_bad_files_change_nothing(self):
        identity_files(self.dir / "good")
        import_identity(self.dir / "good", self.dir / "id")
        before = (self.dir / "id" / "rapport_identity.json").read_bytes()
        identity_files(self.dir / "bad")
        (self.dir / "bad" / "rapport_identity.json").write_text("[]")
        for bad in ("bad", "nowhere"):
            with self.assertRaises(ValueError):
                import_identity(self.dir / bad, self.dir / "id")
        self.assertEqual((self.dir / "id" / "rapport_identity.json").read_bytes(), before)
        self.assertEqual(sorted(p.name for p in (self.dir / "id").iterdir()),
                         ["rapport_identity.json", "rapport_ids.json"])

    def test_names_of_files(self):
        path = self.dir / "a b#é%.txt"
        path.write_text("x")
        content = files_content([path])
        self.assertEqual(paths_of(content[URI_LIST]), [path])
        self.assertEqual(paths_of("# note\r\nhttps://x/y\r\nfile://elsewhere/etc/passwd\r\n"), [])

    def test_shelf(self):
        shelf = Shelf(self.dir / "shelf")
        boxes = [shelf.new() for _ in range(5)]
        shelf.prune()
        self.assertEqual([b.exists() for b in boxes], [False, False, True, True, True])
        self.assertTrue(shelf.room(1, reserve=0))
        self.assertFalse(shelf.room(1 << 60))
        shelf.clear()
        self.assertFalse(shelf.root.exists())


class FindStreamTests(unittest.TestCase):
    """Where a large copy is fetched from, without avahi."""

    TYPE = "_continuity._tcp.local"

    def records(self, name, addr):
        return [(self.TYPE, "PTR", f"{name}.{self.TYPE}", 120), (f"{name}.{self.TYPE}", "SRV", f"{name}-host.local:8771", 120),
                (f"{name}-host.local", "A" if ":" not in addr else "AAAA", addr, 120)]

    def test_local_network(self):
        records = self.records("other", "192.0.2.1") + self.records("ab12", "fe80::1") + self.records("cd34", "192.0.2.9")
        with mock.patch.object(discovery, "lan_interface", return_value="wlan0"), \
             mock.patch.object(discovery, "query_v4", return_value=records), \
             mock.patch.object(bulk, "resolve", return_value=("asked avahi", 1)) as avahi:
            self.assertEqual(appleclip._find_stream({"bonjour_name": "CD34"}), ("192.0.2.9", 8771))
            avahi.assert_not_called()
            self.assertEqual(appleclip._find_stream({"bonjour_name": "ab12"}), ("asked avahi", 1))
            self.assertEqual(appleclip._find_stream({"bonjour_name": "cd34"}, "fe80::7", "awdl0"), ("asked avahi", 1))


if __name__ == "__main__":
    unittest.main()
