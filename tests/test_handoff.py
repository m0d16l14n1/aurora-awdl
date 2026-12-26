# SPDX-License-Identifier: GPL-2.0-only
"""The clipboard and links between two Linux computers (aurora-awdl handoff daemon)."""

from __future__ import annotations

import contextlib
import io
import json
import socket
import ssl
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

from aurora_awdl import cli, continuity
from aurora_awdl.continuity import HandoffPeerService
from aurora_awdl.http_proto import generate_self_signed_cert
from aurora_awdl.mdns import HANDOFF_SERVICE, ServiceRecord


class FakeMdns:
    def __init__(self) -> None:
        self.found: list[ServiceRecord] = []

    def services(self, _service_type: str) -> list[ServiceRecord]:
        return list(self.found)

    def __getattr__(self, _name: str):
        return lambda *a, **k: None


class TwoComputers(unittest.TestCase):
    """Two services on the loopback interface that found each other."""

    def setUp(self) -> None:
        info = SimpleNamespace(name="lo", ipv6_link_local="::1", ifindex=socket.if_nametoindex("lo"))
        for what in (mock.patch.object(continuity, "ensure_interface_up", lambda _n: info),
                     mock.patch.object(continuity, "ensure_peer_neighbor", lambda *a, **k: None),
                     mock.patch.object(continuity, "LinkLocalMdns", lambda **k: FakeMdns())):
            what.start()
            self.addCleanup(what.stop)
        self.got: list[tuple[str, str]] = []

    def service(self, passphrase: str, name: str = "there") -> HandoffPeerService:
        svc = HandoffPeerService(ifname="lo", name=name, port=0, passphrase=passphrase, poll_clipboard=False,
                                 on_clipboard=lambda text, who: self.got.append((who, text)),
                                 on_url=lambda url, who: self.got.append((who, url)))
        svc.start()
        self.addCleanup(svc.stop)
        return svc

    def meet(self, a: HandoffPeerService, port: int, version: str = continuity.PROTOCOL) -> None:
        a._mdns.found = [ServiceRecord(HANDOFF_SERVICE, "b", "b", "b.local.", port, ipv6="::1",
                                       txt={"v": version})]

    def sent(self, a: HandoffPeerService, text: str, kind: str = "clipboard") -> int:
        """Send, and wait until the other side has handled every connection."""
        n = a.broadcast(kind, text)
        for svc in self.services:
            for _ in range(8):
                self.assertTrue(svc._free_conns.acquire(timeout=5))
            svc._free_conns.release(8)
        return n

    def pair(self, mine: str, theirs: str) -> tuple[HandoffPeerService, HandoffPeerService]:
        a, b = self.service(mine, "here"), self.service(theirs)
        self.meet(a, b.actual_port)
        self.services = [b]
        return a, b

    def test_text_and_links(self) -> None:
        a, _b = self.pair("one two three", "one two three")
        text = "Grüße 🙂\n" + "\x01" * 150_000
        self.assertEqual(self.sent(a, text), 1)
        self.assertEqual(self.sent(a, "https://example.com", "url"), 1)
        self.assertEqual(self.got, [("here", text), ("here", "https://example.com")])

    def test_another_passphrase_gets_nothing(self) -> None:
        a, _b = self.pair("one two three", "one two four")
        with self.assertLogs(continuity.LOG, "WARNING") as logs:
            self.assertEqual(self.sent(a, "secret"), 0)
        self.assertIn("nothing sent", logs.output[0])
        self.assertEqual(self.got, [])

    def test_a_computer_that_left_is_not_asked(self) -> None:
        a, b = self.pair("p", "p")
        self.assertEqual([r.instance for r in a.peers()], ["b"])
        self.meet(a, b.actual_port, version="1")
        self.assertEqual(a.peers(), [])  # it would not understand us
        a._mdns.found = []
        self.assertEqual(self.sent(a, "text"), 0)

    def test_without_a_passphrase_it_does_not_start(self) -> None:
        with self.assertRaises(ValueError):
            HandoffPeerService(ifname="lo")
        err = io.StringIO()
        with contextlib.redirect_stderr(err), mock.patch("sys.stdin", io.StringIO()), \
                mock.patch.dict("os.environ"):
            cli.os.environ.pop("AURORA_AWDL_PASSPHRASE", None)
            self.assertEqual(cli.main(["handoff", "daemon"]), 1)
        self.assertIn("passphrase", err.getvalue())

    # ------------------------------------------------------- strangers

    def stranger(self, port: int):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        raw = socket.create_connection(("::1", port), timeout=5)
        tls = ctx.wrap_socket(raw)
        self.addCleanup(tls.close)
        lines = tls.makefile("rb")
        self.addCleanup(lines.close)
        return tls, lines

    def test_a_stranger_can_not_send(self) -> None:
        _a, b = self.pair("p", "p")
        body = {"kind": "url", "text": "https://bad.example", "sender": "friend"}
        for last in ({"payload": body}, {"payload": body, "proof": "0" * 64}, {"payload": body, "proof": "é"},
                     {"payload": body, "sig": ""}, {"payload": 1}, [], "x"):
            tls, lines = self.stranger(b.actual_port)
            continuity._write_line(tls, {"nonce": "n"})
            self.assertIn("proof", json.loads(lines.readline()))
            tls.sendall(json.dumps(last).encode() + b"\n")
            self.assertEqual(lines.readline(), b"")
        self.assertEqual(self.got, [])

    def test_a_message_is_no_use_a_second_time_or_elsewhere(self) -> None:
        """Somebody in the middle hears a whole conversation: with b, over a certificate of their own."""
        a, b = self.pair("p", "p")
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = generate_self_signed_cert(Path(tmp), "middle")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(cert), str(key))
        door = socket.create_server(("::1", 0), family=socket.AF_INET6)
        self.addCleanup(door.close)
        heard: list[bytes] = []

        def middle() -> None:
            conn, _addr = door.accept()
            with ctx.wrap_socket(conn, server_side=True) as tls, tls.makefile("rb") as lines:
                far, far_lines = self.stranger(b.actual_port)
                far.sendall(lines.readline())
                tls.sendall(far_lines.readline())
                with contextlib.suppress(OSError):
                    heard.append(lines.readline())

        t = threading.Thread(target=middle)
        t.start()
        self.meet(a, door.getsockname()[1])
        with self.assertLogs(continuity.LOG, "WARNING"):
            self.assertEqual(a.broadcast("clipboard", "secret"), 0)
        t.join(5)
        self.assertEqual((heard, self.got), ([b""], []))


if __name__ == "__main__":
    unittest.main()
