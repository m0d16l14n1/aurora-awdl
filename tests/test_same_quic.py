# SPDX-License-Identifier: GPL-2.0-only
"""The service in Rust against the Python version, as test_same_http.py: transfers over HTTP/3."""

import asyncio
import contextlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import socket
import threading
import time
import unittest

from aurora_awdl import http_proto, quic
from tests import test_same_http as http
from tests.test_same import ROUNDS, Probe, odc, tree

if quic.quic_available():
    from aioquic.asyncio import connect
    from aioquic.buffer import encode_uint_var
    from aioquic.h3.connection import encode_frame
    from aioquic.h3.events import DataReceived, HeadersReceived
    import pylsqpack


class Python(http.Python):
    """The Python server over HTTP/3. The one over HTTPS beside it holds what both share."""

    def __init__(self, folder, tls, answer="yes"):
        super().__init__(folder, tls, answer)
        cert, key = http_proto.generate_self_signed_cert(tls)
        ctx = self.srv._httpd
        self.h3 = quic.ShareQuicServer("::1", "lo", 0, cert, key, ctx)
        self.h3.start()
        self.port = self.h3.actual_port

    def close(self):
        self.h3.stop()
        super().close()


class Talk(quic._H3Client if quic.quic_available() else object):
    """A client that sends what it is told to, in the pieces it is told to"""

    async def ask(self, headers, pieces, end=True, timeout=15):
        """The answer: (status and other headers, body)"""
        sid = self.begin(headers)
        return await self.finish(sid, pieces, end, timeout)

    def begin(self, headers):
        sid = self._quic.get_next_available_stream_id()
        self._waiters[sid] = asyncio.get_running_loop().create_future()
        self._quic.send_stream_data(sid, headers if isinstance(headers, bytes) else encode_frame(1, pylsqpack.Encoder().encode(sid, headers)[1]))
        return sid

    async def finish(self, sid, pieces, end=True, timeout=15):
        for p in pieces:
            if self._waiters[sid].done():  # refused: no use in sending on
                self._quic.reset_stream(sid, 0x10c)
                break
            self._quic.send_stream_data(sid, p)
            self.transmit()
            if len(pieces) < 50:
                await asyncio.sleep(0)
        else:
            if end:
                self._quic.send_stream_data(sid, b"", end_stream=True)
        self.transmit()
        headers, body = await asyncio.wait_for(asyncio.shield(self._waiters[sid]), timeout)
        return dict(headers), bytes(body)


def talk(port, what, protocol=Talk):
    """Run what(client) over a connection of its own"""
    async def run():
        config = quic._make_config(is_client=True)
        async with connect("::1", port, configuration=config, create_protocol=protocol, wait_connected=True) as client:
            return await what(client)
    return asyncio.run(run())


def head(path, *more, method="POST"):
    return [(b":method", method.encode()), (b":scheme", b"https"), (b":authority", b"x"), (b":path", path.encode()), *more]


@unittest.skipUnless(http.SHARE and http.SHARE.exists() and quic.quic_available(), "the examples are not built, or no aioquic")
class SameQuic(http.SameHttp):
    """What is said of transfers over HTTPS holds for these too: only how they are carried differs."""

    # -------------------------------------------------------------------------------------- headers

    def test_headers(self):
        probe, r = self.closing(Probe()), self.rnd
        names = [":status", ":path", ":method", "content-type", "totalbytes", "x", "accept", "user-agent", "a" * 200]
        values = ["200", "404", "POST", "GET", "/", "/Upload", "https", "*/*", "application/octet-stream", "", "x" * 300, "12345", "AirDrop/1.0"]
        value = lambda: r.choice((r.choice(values), "".join(chr(r.randrange(32, 127)) for _ in range(r.randrange(40)))))
        for _ in range(300 * ROUNDS):
            headers = [(r.choice(names), value()) for _ in range(r.randrange(12))]
            raw = [(k.encode(), v.encode()) for k, v in headers]
            theirs = pylsqpack.Encoder().encode(0, raw)[1]
            self.assertEqual([tuple(h) for h in probe("qpack_decode", data=theirs.hex())], headers)
            ours = bytes.fromhex(probe("qpack_encode", headers=headers))
            if headers:
                self.assertEqual(pylsqpack.Decoder(0, 0).feed_header(0, ours)[1], raw)
            self.assertEqual([tuple(h) for h in probe("qpack_decode", data=ours.hex())], headers)
            broken = bytearray(theirs)
            for _ in range(r.randrange(1, 4)):
                broken[r.randrange(len(broken))] = r.randrange(256)
            broken = bytes(broken[:r.choice((len(broken), r.randrange(len(broken))))])
            try:
                want = pylsqpack.Decoder(0, 0).feed_header(0, broken)[1]
            except Exception:
                want = None
            try:
                got = [(k.encode(), v.encode("latin-1", "replace")) for k, v in probe("qpack_decode", data=broken.hex())]
            except ValueError:
                got = None
            if want is not None and got is not None and all(b < 128 for k, v in want for b in k + v):
                self.assertEqual(got, want, broken.hex())
            elif want is not None and got is None:
                self.fail(f"refused, but Python reads {want}: {broken.hex()}")

    # -------------------------------------------------------------------------------------- servers

    def pieces(self, body):
        """The body in DATA frames of all sizes with other things in between, cut anywhere"""
        r, out, at = self.rnd, bytearray(), 0
        while at < len(body):
            n = r.choice((1, 10, 1000, 65536, 300000))
            out += encode_frame(0, body[at:at + n])
            at += n
            if r.random() < 0.1:
                out += encode_uint_var(0x21 + 0x1f * r.randrange(1000)) + encode_uint_var(5) + b"never"
            if r.random() < 0.1:
                out += encode_frame(0, b"")
        cuts = sorted({0, len(out), *(r.randrange(len(out) + 1) for _ in range(r.randrange(6)))})
        return [bytes(out[a:b]) for a, b in zip(cuts, cuts[1:])]

    def request(self, path, body, headers=(), how=None):
        """As the requests over HTTPS are written"""
        return head(path, *((k.lower().encode(), v.encode()) for k, v in (h.split(": ") for h in headers))), body

    def strange(self):
        r = self.rnd
        return r.choice((
            (head("/Discover", method="GET"), b""),
            (head("/Upload", method="PUT"), b"abc"),
            (head("/Discover"), bytes(17 << 20)),
        ))

    def servers(self):
        rust, rust_dir = self.rust()
        python_dir = self.folder("python")
        python = self.closing(Python(python_dir, self.tmp / "tls"))
        statuses = {}
        for i in self.rounds(10, {b"200", b"400", b"401"}, statuses):
            script = self.script()
            sent = [(h, self.pieces(body)) for h, body in script]
            results = {}

            def run(name, port):
                async def go(client):
                    return [await client.ask(h, p) for h, p in sent]
                results[name] = talk(port, go)
            sides = [threading.Thread(target=run, args=a) for a in (("python", python.port), ("rust", rust.port))]
            [t.start() for t in sides]
            [t.join() for t in sides]
            said = [(h[3][1], len(body), *(results[k][n][0][b":status"] for k in ("python", "rust"))) for n, (h, body) in enumerate(script)]
            self.assertEqual(results["rust"], results["python"], (i, said))
            python.srv.uploads._grants.clear()
            rust.say("forget")
            self.assertEqual(self.finished(rust, self.events(rust, "forgot")), self.finished(python, self.events(python)), i)
            self.assertEqual([(k, v[:2]) for k, v in tree(rust_dir).items()], [(k, v[:2]) for k, v in tree(python_dir).items()])
            for h, _ in results["python"]:
                statuses[h[b":status"]] = statuses.get(h[b":status"], 0) + 1

    def finished(self, side, events):
        """What happened, by kind. The sender has its answer before the files are in their place: that may be
        told after the next request came, or later still."""
        count = lambda kind: sum(kind in e for e in events)
        while count("ended") < count("started"):
            e = side.lines.get(timeout=10)
            events.append({**e, "error": bool(e["error"])} if "ended" in e else e)
        return [[e for e in events if kind in e] for kind in ("ask", "started")], sorted(json.dumps(e) for e in events if "files" in e or "ended" in e)

    def script(self):
        r, parts = self.rnd, []
        for _ in range(r.randrange(1, 5)):
            kind = r.random()
            if kind < 0.2:
                parts.append(self.request("/Discover", r.choice((b"", plistlib.dumps({})))))
            elif kind < 0.35:
                parts.append(self.request("/Ask", self.ask_body()))
            elif kind < 0.75:
                parts += [self.request("/Ask", self.ask_body()), self.upload()]
            elif kind < 0.8:
                parts.append(self.upload())
            elif kind < 0.85:
                parts.append(self.request("/Ask", r.choice((b"junk", b"bplist00", plistlib.dumps([1])))))
            elif kind < 0.9:
                parts.append(self.request("/Upload", b""))
            elif kind < 0.95:
                parts.append(self.request("/Other", b"abc"))
            else:
                parts.append(self.strange())
        return parts

    def test_what_is_left_of_a_yes(self):
        """An upload that broke off may be tried again, but not once the sender has asked for something else."""
        files = plistlib.dumps({"SenderComputerName": "Phone", "Files": [{"FileName": "a.bin", "FileBomPath": "./a.bin", "FileSize": 10}]})
        link = plistlib.dumps({"SenderComputerName": "Phone", "Files": [], "Items": ["https://example.org"]})
        good, junk = odc([("a.bin", 0o100644, b"0123456789")]), b"junk" * 80
        rust, _ = self.rust()
        for script, want in (
            ([files, junk, good], [b"200", b"400", b"200"]),
            ([files, junk, files, good, link, good], [b"200", b"400", b"200", b"200", b"200", b"401"]),
        ):
            async def go(client):
                return [(await client.ask(head("/Ask" if body in (files, link) else "/Upload"), [encode_frame(0, body)]))[0][b":status"] for body in script]
            self.assertEqual(talk(rust.port, go), want)

    def test_no_end(self):
        """An iPhone does not end its upload until it has the answer."""
        rust, folder = self.rust()
        body = odc([("a.bin", 0o100644, os.urandom(3_000_000))])
        # Not a random one: a yes to nothing but links lets no files in
        ask = plistlib.dumps({"SenderComputerName": "Phone", "Files": [{"FileName": "a.bin", "FileBomPath": "./a.bin", "FileSize": 3_000_000}]})

        async def go(client):
            await client.ask(head("/Ask"), [encode_frame(0, ask)])
            return await client.ask(head("/Upload", (b"content-type", b"application/x-cpio")), [encode_frame(0, body)], end=False, timeout=5)
        self.assertEqual(talk(rust.port, go)[0][b":status"], b"200")
        self.assertTrue(rust.get("ended")["ended"])
        self.assertEqual((folder / "a.bin").stat().st_size, 3_000_000)

    def test_many_at_once(self):
        """Requests beside each other, while a question is open"""
        rust, _ = self.rust("wait")

        async def go(client):
            asked = asyncio.ensure_future(client.ask(head("/Ask"), [encode_frame(0, self.ask_body())]))
            await asyncio.sleep(0.2)
            others = await asyncio.gather(*(client.ask(head("/Discover"), []) for _ in range(100)))
            self.assertFalse(asked.done())
            rust.say("no")
            return [h[b":status"] for h, _ in others], (await asked)[0][b":status"]
        self.assertEqual(talk(rust.port, go), ([b"200"] * 100, b"401"))

    def test_uploads_without_a_yes(self):
        """However many there are, and though nobody wants to hear the answers: others are served."""
        rust, folder = self.rust()

        async def go():
            async with contextlib.AsyncExitStack() as held:
                for _ in range(3):
                    config = quic._make_config(is_client=True)
                    config.max_stream_data = 0
                    client = await held.enter_async_context(connect("::1", rust.port, configuration=config, create_protocol=Deaf, wait_connected=True))
                    for _ in range(32):
                        client._quic.send_stream_data(client.begin(head("/Upload")), encode_frame(0, b"x" * 10))
                    client.transmit()
                await asyncio.sleep(0.5)
                began = time.monotonic()
                async with connect("::1", rust.port, configuration=quic._make_config(is_client=True), create_protocol=Talk, wait_connected=True) as other:
                    self.assertEqual((await other.ask(head("/Discover"), []))[0][b":status"], b"200")
                self.assertLess(time.monotonic() - began, 3)
        asyncio.run(go())
        self.assertEqual(tree(folder), {})

    def test_nonsense(self):
        """It harms nobody but the request itself."""
        rust, folder = self.rust()
        r = self.rnd

        async def go(client):
            for i in range(60):
                sid = client._quic.get_next_available_stream_id(is_unidirectional=r.random() < 0.2)
                data = r.choice((
                    r.randbytes(r.randrange(200)),
                    b"\x01\xff\xff\xff\xff\xff\xff\xff\xff" + bytes(100),
                    encode_frame(0, b"no headers"),
                    encode_frame(4, b""),
                    encode_frame(1, r.randbytes(50)),
                    encode_frame(1, b""),
                    encode_frame(1, pylsqpack.Encoder().encode(sid, head("/Ask"))[1]) + r.randbytes(50),
                    encode_frame(1, pylsqpack.Encoder().encode(sid, head("/Upload"))[1]) + encode_frame(4, b"")))
                client._quic.send_stream_data(sid, data, end_stream=r.random() < 0.7)
                if r.random() < 0.2 and not client._quic._streams[sid].sender.buffer_is_empty:
                    client._quic.reset_stream(sid, 5)
                client.transmit()
                if i % 20 == 0:
                    await asyncio.sleep(0.02)
            return client._h3_closed
        talk(rust.port, go, Deaf)

        async def well(client):
            return (await client.ask(head("/Discover"), []))[0][b":status"]
        self.assertEqual(talk(rust.port, well), b"200")
        self.assertEqual(tree(folder), {})

    # -------------------------------------------------------------------------------------- clients

    def run_python(self, port, paths, timeout=10.0):
        c = quic.make_quic_client(http_proto.ShareClient, "lo")(
            ipv6="::1", port=port, sender_name="Phone", sender_model="iPhone", sender_id="0123456789ab", timeout=timeout)
        try:
            c.send_files(paths)
            return "ok"
        except PermissionError:
            return "declined"
        except TimeoutError:
            return "TimedOut"
        except ConnectionError:
            return "ConnectionReset"
        except Exception as exc:
            return str(exc) if "HTTP" in str(exc) or "space" in str(exc) else "bad"
        finally:
            c.close()

    def run_rust(self, port, paths, timeout=10.0):
        real = http.Share

        def share(what, **args):
            return real(what, h3=True, **args)
        http.Share = share
        try:
            return super().run_rust(port, paths, timeout)
        finally:
            http.Share = real

    def rust(self, answer="yes", name="rust"):
        d = self.folder(name)
        s = self.closing(http.Share("serve", dir=str(d), name="Air Ж", answer=answer, h3=True))
        s.port = s.get("port")["port"]
        return s, d

    def test_clients(self):
        """What a server gets from each, and what they make of its answers"""
        info = plistlib.dumps({"ReceiverComputerName": "Phone"}, fmt=plistlib.FMT_BINARY)
        paths = self.files()
        for name, answers in {
            "plain": [(200, info), (200, info), (200, b"")],
            "no": [(200, info), (401, b"")],
            "discover fails": [(500, b"")],
            "upload fails": [(200, info), (200, info), (400, b"")],
            "full": [(200, info), (200, info), (507, b"")],
            "nonsense": [(200, b"hello"), (200, b"hello"), (200, b"hello")],
        }.items():
            with self.subTest(name):
                seen = []
                for run in (self.run_python, self.run_rust):
                    left, got = list(answers), []

                    def reply(self, sid, req, left=left, got=got):
                        self._close_request(sid)
                        got.append(({k: v for k, v in req.headers if k != b":authority"}, bytes(req.body)))
                        status, body = left.pop(0)
                        self._http.send_headers(sid, [(b":status", str(status).encode())])
                        self._http.send_data(sid, body, end_stream=True)
                        self.transmit()
                    server = self.recorder(reply)
                    result = run(server.actual_port, paths)
                    server.stop()
                    for i, (h, body) in enumerate(got):
                        if h[b":path"] == b"/Upload":
                            into = self.folder(f"got-{self.rnd.random()}")
                            http.archive.extract_share_archive(body, into)
                            got[i] = (h, tree(into))
                    seen.append((result, got))
                self.assertEqual(seen[1], seen[0])

    def recorder(self, reply):
        """A server of which only the end of a request is ours"""
        class Record(quic._ShareH3Server):
            def _h3_event(self, event):
                req = self._requests.setdefault(event.stream_id, quic._Request())
                if isinstance(event, HeadersReceived):
                    req.headers.extend(event.headers)
                elif isinstance(event, DataReceived):
                    req.body += event.data
                if event.stream_ended:
                    reply(self, event.stream_id, req)
        cert, key = http_proto.generate_self_signed_cert(self.tmp / "tls")
        real, quic._ShareH3Server = quic._ShareH3Server, Record
        try:
            server = quic.ShareQuicServer("::1", "lo", 0, cert, key, type("Ctx", (), {})())
            server.start()
        finally:
            quic._ShareH3Server = real
        self.addCleanup(server.stop)
        return server

    def test_refused_in_the_middle(self):
        """The receiver answers at the first byte: nobody sends the other 300 MB."""
        python = self.closing(Python(self.folder("python"), self.tmp / "tls"))
        python.h3.ctx.uploads.take = lambda peer: None
        big = self.tmp / "big.bin"
        big.write_bytes(os.urandom(1 << 20) * 300)
        for run in (self.run_python, self.run_rust):
            began = time.monotonic()
            self.assertIn("HTTP 401", run(python.port, [big]))
            self.assertLess(time.monotonic() - began, 5)

    def test_transfers(self):
        real, http.Python = http.Python, Python
        try:
            super().test_transfers()
        finally:
            http.Python = real

    def test_no(self):
        real, http.Python = http.Python, Python
        try:
            super().test_no()
        finally:
            http.Python = real

    def test_the_sender_gives_up(self):
        rust, _ = self.rust("wait")
        paths = self.files()
        python = quic.make_quic_client(http_proto.ShareClient, "lo")(ipv6="::1", port=rust.port, timeout=10.0)
        t = threading.Thread(target=lambda: self.assertRaises(Exception, python.send_files, paths))
        t.start()
        rust.get("ask")
        began = time.monotonic()
        python.abort()
        t.join(5)
        python.close()
        rust.get("gone")
        sender = self.closing(http.Share("send", port=rust.port, paths=[str(p) for p in paths], h3=True))
        rust.get("ask")
        sender.say("stop")
        self.assertEqual(sender.get("failed")["kind"], "cancelled")
        rust.get("gone")
        self.assertLess(time.monotonic() - began, 3)

    def test_the_sender_gives_up_in_the_middle(self):
        rust, folder = self.rust()
        big = self.tmp / "big.bin"
        big.write_bytes(os.urandom(1 << 20) * 600)
        sender = self.closing(http.Share("send", port=rust.port, paths=[str(big)], h3=True))
        rust.get("started")
        sender.say("stop")
        self.assertEqual(sender.get("failed")["kind"], "cancelled")
        self.assertFalse(rust.get("ended")["ended"])
        self.assertEqual(tree(folder), {})

    def test_nobody_there(self):
        """Neither waits longer than it was told to."""
        silent = self.closing(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
        silent.bind(("::1", 0))
        for run in (self.run_python, self.run_rust):
            began = time.monotonic()
            self.assertEqual(run(silent.getsockname()[1], self.files(), 1.5), "TimedOut")
            self.assertLess(time.monotonic() - began, 4)

    def test_stopping_ends_every_connection(self):
        rust, _ = self.rust("wait")

        async def go(client):
            self.assertEqual((await client.ask(head("/Discover"), []))[0][b":status"], b"200")
            asked = asyncio.ensure_future(client.ask(head("/Ask"), [encode_frame(0, self.ask_body())]))
            await asyncio.to_thread(rust.get, "ask")
            rust.say("stop")
            with self.assertRaises(ConnectionError):
                await asked
        talk(rust.port, go)
        both = rust.get("stopped", "gone") | rust.get("stopped", "gone")
        self.assertTrue(both["gone"])
        self.assertLess(both["stopped"], 1)

    def test_no_more_than_twelve_from_one(self):
        rust, _ = self.rust()

        async def go():
            async with asyncio.TaskGroup() as g:
                done, count, results = asyncio.Event(), 0, []

                async def one():
                    try:
                        async with asyncio.timeout(5), connect("::1", rust.port, configuration=quic._make_config(is_client=True),
                                                               create_protocol=Talk, wait_connected=True) as client:
                            await client.ask(head("/Discover"), [])
                            results.append(True)
                            if len(results) == 13:
                                done.set()
                            await done.wait()
                    except (ConnectionError, TimeoutError):
                        results.append(False)
                        if len(results) == 13:
                            done.set()
                for _ in range(13):
                    g.create_task(one())
            return results
        self.assertEqual(sorted(asyncio.run(go())), [False] + [True] * 12)
        time.sleep(0.3)  # and they are free again

        async def well(client):
            return (await client.ask(head("/Discover"), []))[0][b":status"]
        self.assertEqual(talk(rust.port, well), b"200")

    # Nothing about HTTP, or about what only HTTP/1.1 has
    test_lists = test_refused_and_left_standing = test_an_answer_that_never_comes = test_what_strangers_can_hold = None


class Deaf(Talk):
    """It does not mind what comes back."""

    def quic_event_received(self, event):
        if isinstance(event, quic.ConnectionTerminated):
            self._h3_closed = True


if __name__ == "__main__":
    unittest.main()
