# SPDX-License-Identifier: GPL-2.0-only
"""The Rust version of the Apple clipboard against the Python one. How: tests/test_same.py"""

import base64
import json
import random
import shutil
import struct
import tempfile
import unittest
import uuid
from pathlib import Path

from aurora_awdl.companion import crypto, identity, protocol
from tests.companion.test_session import FakePeer
from tests.test_same import ALPHABET, PROBE, ROUNDS, SEED, Probe


def shape(v):
    """As opack_json in service/examples/same.rs"""
    if v is None:
        return None
    if isinstance(v, bool):
        return ["bool", v]
    if isinstance(v, int):
        return ["int", v]
    if isinstance(v, float):
        return ["float", struct.pack(">d", v).hex()]
    if isinstance(v, str):
        return ["str", v]
    if isinstance(v, bytes):
        return ["data", v.hex()]
    if isinstance(v, uuid.UUID):
        return ["uuid", v.hex]
    if isinstance(v, list):
        return ["list", [shape(x) for x in v]]
    return ["dict", [[shape(k), shape(x)] for k, x in v.items()]]


@unittest.skipUnless(PROBE, "the probe is not built")
class SameApple(unittest.TestCase):
    def setUp(self):
        self.rnd = random.Random(f"{SEED} {self.id()}")
        self.addCleanup(lambda: self._outcome.success or print(f"SAME_SEED={SEED}"))
        self.probe = Probe()
        self.addCleanup(self.probe.close)

    def value(self, depth=0):
        r = self.rnd
        kind = r.randrange(9 if depth < 4 else 6)
        if kind == 0:
            return r.choice((None, True, False))
        if kind == 1:
            return r.choice((r.randrange(0x28), r.randrange(0x100), r.randrange(1 << 16), r.randrange(1 << 32), r.randrange(1 << 64)))
        if kind in (2, 3):
            return "".join(r.choice(ALPHABET) for _ in range(r.choice((0, 1, 5, 12, 40, 100, 300))))
        if kind in (4, 5):
            return r.randbytes(r.choice((0, 1, 0x20, 0x21, 0xff, 0x100, 70000)))
        if kind == 6:
            return [self.value(depth + 1) for _ in range(r.choice((0, 1, 3, 14, 15, 16, 20)))]
        return {"".join(r.choice("abc_") for _ in range(r.randrange(1, 5))) if r.random() < 0.9 else r.randrange(300): self.value(depth + 1)
                for _ in range(r.choice((0, 1, 3, 14, 15, 16, 20)))}

    def test_messages(self):
        for _ in range(100 * ROUNDS):
            v = self.value()
            raw = crypto.opack_encode(v)
            self.assertEqual(self.probe("opack", data=raw.hex()), [shape(v), raw.hex()])

    def pointers(self, raw_values):
        """A list in which later values point at earlier ones, as Apple's encoder writes it"""
        out, seen = bytearray([0xdf]), []
        for raw in raw_values:
            if raw in seen and self.rnd.random() < 0.8:
                i = seen.index(raw)
                out += bytes([0xa0 + i]) if i <= 0x20 and self.rnd.random() < 0.8 else bytes([0xc1, i])
                continue
            out += raw
            if len(raw) > 1 and raw not in seen:
                seen.append(raw)
        return bytes(out + b"\x03")

    def test_pointers_and_rare_types(self):
        r = self.rnd
        for _ in range(200 * ROUNDS):
            some = [crypto.opack_encode(r.choice(("name", "x", 7, 300, 70000, b"abc", b"", "Фото"))) for _ in range(5)]
            some += [b"\x05" + r.randbytes(16), b"\x06" + r.randbytes(8), b"\x35" + struct.pack("<f", r.random()), b"\x36" + struct.pack("<d", r.random())]
            raw = self.pointers([r.choice(some) for _ in range(r.randrange(40))])
            got = self.probe("opack", data=raw.hex())
            self.assertEqual(got[0], shape(crypto.opack_decode(raw)[0]))

    def test_damage(self):
        """What is damaged is refused, or read as Python reads it"""
        read = 0
        for _ in range(400 * ROUNDS):
            raw = bytearray(crypto.opack_encode({"a": self.rnd.choice(("text", 5000)), "b": [1, b"xy", "text"], "c": {"d": "text"}}))
            for _ in range(self.rnd.randrange(1, 4)):
                raw[self.rnd.randrange(len(raw))] = self.rnd.randrange(256)
            raw = bytes(raw[:self.rnd.choice((len(raw), self.rnd.randrange(1, len(raw))))])
            try:
                got = self.probe("opack", data=raw.hex())[0]
            except ValueError:
                continue
            read += 1
            if "nan" not in repr(value := crypto.opack_decode(raw)[0]) and "dict" not in json.dumps(got):
                self.assertEqual(got, shape(value), raw.hex())
        self.assertGreater(read, 20)
        for deep in (b"\xd1" * 5000, b"\xdf" * 5000, b"\xe1" * 5000):
            with self.assertRaises(ValueError):
                self.probe("opack", data=deep.hex())

    def test_tlv8_and_keys(self):
        r = self.rnd
        for _ in range(100 * ROUNDS):
            items = [(r.randrange(4), r.randbytes(r.choice((0, 1, 254, 255, 256, 510, 600)))) for _ in range(r.randrange(5))]
            raw = crypto.tlv8_encode(items)
            self.assertEqual(self.probe("tlv8", items=[(t, d.hex()) for t, d in items]), raw.hex())
            raw = raw[:r.choice((len(raw), r.randrange(len(raw) + 1)))]
            for tag in range(4):
                want = crypto.tlv8_decode(raw).get(tag)
                self.assertEqual(self.probe("tlv8_get", data=raw.hex(), tag=tag), None if want is None else want.hex())
            secret, salt, info = r.randbytes(32), r.randbytes(r.choice((0, 24))), r.randbytes(r.randrange(40))
            self.assertEqual(self.probe("derive", secret=secret.hex(), salt=salt.hex(), info=info.hex()),
                             crypto.hkdf_sha512(secret, salt, info, 32).hex())
        for _ in range(5 * ROUNDS):
            seed, data = r.randbytes(32), r.randbytes(r.randrange(200))
            self.assertEqual(self.probe("sign", seed=seed.hex(), data=data.hex()), crypto.ed25519_sign(seed, data).hex())

    def test_identity(self):
        folder = Path(tempfile.mkdtemp(prefix="same-id-"))
        self.addCleanup(shutil.rmtree, folder)
        keys = {"edSK": self.rnd.randbytes(32), "edPK": self.rnd.randbytes(32), "dIRK": self.rnd.randbytes(16)}
        (folder / "rapport_identity.json").write_text(json.dumps(
            [{"data": None}, {}, {"data": base64.b64encode(b"\xff\xff").decode()}, {"data": base64.b64encode(crypto.opack_encode(keys)).decode()}]))
        with self.assertRaises(ValueError):
            self.probe("identity", path=str(folder))
        (folder / "rapport_ids.json").write_text(json.dumps({"idsDeviceID": "ABC-1"}))
        me, _ = identity.load(str(folder))
        self.assertEqual(self.probe("identity", path=str(folder)),
                         [me.ed_sk.hex(), me.ed_pk.hex(), me.ids_id, protocol.device_info_id(me.ed_pk_hex)])
        (folder / "rapport_identity.json").write_text("[]")
        with self.assertRaises(ValueError):
            self.probe("identity", path=str(folder))

    def peer(self, **how):
        p = FakePeer(**how)
        p.start()
        self.addCleanup(p.listener.close)
        self.addCleanup(p.join, 5)
        return p

    def test_connection(self):
        big = self.rnd.randbytes(300_000)
        p = self.peer(respond=lambda q: {"rActPayload": big if len(p.requests) < 4 else b""})
        self.assertEqual(self.probe("companion", port=p.port, times=3), {"got": [big.hex(), big.hex(), None], "name": "User's Mac"})
        p.join(5)
        self.assertIsNone(p.error)
        self.assertEqual({t: v for t, v in p.m1_tlv.items() if t != 3}, {6: b"\x01", 0x19: b"\x01"})
        self.assertEqual(len(p.m3_inner[0x0a]), 64)
        info = protocol.build_system_info("IDS-TEST", name="here", dev_id=protocol.device_info_id("ab" * 32))
        self.assertEqual(p.requests[0], {"_i": "_systemInfo", "_t": 2, "_x": 1, "_c": info})
        self.assertEqual(p.requests[1], crypto.opack_decode(protocol.payload_request_body("pbpaste2", xid=2))[0])

    def test_connection_that_fails(self):
        for how in ({"authenticate": False}, {"close_after_auth": True}, {"wrong_key": True, "respond": lambda q: {"rActPayload": b"x"}}):
            got = self.probe("companion", port=self.peer(**how).port, times=1)
            self.assertIn("fault", got, how)
            self.assertFalse(got["refused"], (how, got))


if __name__ == "__main__":
    unittest.main()
