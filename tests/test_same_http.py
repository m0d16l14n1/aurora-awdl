# SPDX-License-Identifier: GPL-2.0-only
"""The service in Rust against the Python version, as test_same.py: transfers over HTTPS.

Both servers are sent the same bytes, however strange, and must answer the same; both clients send the same
to a server that records it, and must take the same answers.
"""

import datetime
import gzip
import itertools
import json
import os
from pathlib import Path
import plistlib
import queue
import random
import re
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from aurora_awdl import archive, continuity
from aurora_awdl.http_proto import ShareClient, ShareServer, generate_self_signed_cert
from tests.test_same import PROBE, ROUNDS, SEED, Probe, odc, tree

SHARE = PROBE and PROBE.with_name("share")
CLIENT_TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
CLIENT_TLS.check_hostname = False
CLIENT_TLS.verify_mode = ssl.CERT_NONE


def plain(v):
    """As it looks once it went through JSON: no data"""
    if isinstance(v, dict):
        return {k: plain(x) for k, x in v.items()}
    if isinstance(v, list):
        return [plain(x) for x in v]
    return None if isinstance(v, bytes) else v


def spelled(v):
    """All a list says, also where it says the same twice by pointing at it"""
    if isinstance(v, dict):
        return "{" + ", ".join(f"{k!r}: {spelled(v[k])}" for k in sorted(v)) + "}"
    return "[" + ", ".join(map(spelled, v)) + "]" if isinstance(v, list) else repr(v)


class Share:
    """The Rust side, as a process"""

    def __init__(self, what, **args):
        self.p = subprocess.Popen([str(SHARE), what, json.dumps(args)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.lines = queue.Queue()
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self):
        for line in self.p.stdout:
            self.lines.put(json.loads(line))
        self.lines.put(None)

    def say(self, word):
        self.p.stdin.write(word + "\n")
        self.p.stdin.flush()

    def get(self, *kinds, timeout=15):
        """The next event of one of these kinds"""
        end = time.monotonic() + timeout
        while True:
            event = self.lines.get(timeout=max(0.01, end - time.monotonic()))
            if event is None:
                raise AssertionError(f"it ended without {kinds}")
            if any(k in event for k in kinds):
                return event

    def close(self):
        self.p.kill()
        self.p.wait(5)
        self.reader.join(5)
        self.p.stdin.close()
        self.p.stdout.close()


class Python:
    """The Python server, which says what happens in the same words"""

    def __init__(self, folder, tls, answer="yes"):
        self.lines, self.answer = queue.Queue(), answer
        put = self.lines.put
        self.srv = ShareServer(
            bind_ipv6="::1", port=0, ifindex=0, receive_dir=folder, computer_name="Air Ж", model_name="Mac", cert_dir=tls,
            ask_callback=self.ask, on_upload_start=lambda _i, _r, total, *_: put({"started": total}),
            on_received_upload=lambda _i, files, _r: put({"files": [str(p.relative_to(folder.resolve())) for p in files]}),
            on_upload_end=lambda _i, _r, ok, error: put({"ended": ok, "error": error}))
        self.srv.start()
        self.port = self.srv.actual_port
        # With a new yes the sender starts afresh. The Python version keeps the one of an upload that broke off
        # for whatever comes next, even after another share: not as it should be.
        uploads, left = self.srv.uploads, []
        put_back, grant = uploads.put_back, uploads.grant

        def broke_off(remote, g):
            left.append(g)
            put_back(remote, g)

        def afresh(*args, **more):
            for waiting in uploads._grants.values():
                waiting[:] = [g for g in waiting if not any(g is old for old in left)]
            left.clear()
            grant(*args, **more)
        uploads.put_back, uploads.grant = broke_off, afresh

    def ask(self, o):
        self.lines.put({"ask": plain([o.sender_name, o.sender_model, o.sender_id, o.transfer_id, o.files, o.items, o.icon.hex(), o.total_bytes])})
        return self.answer == "yes"

    def close(self):
        self.srv.stop()


class Recorder:
    """A server that writes down what it gets, one request per answer it was given"""

    def __init__(self, tls):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(*map(str, generate_self_signed_cert(tls)))
        self.sock = socket.create_server(("::1", 0), family=socket.AF_INET6)
        self.port = self.sock.getsockname()[1]

    def close(self):
        self.sock.close()

    def run(self, answers):
        """answers: per request (bytes, how): keep, close, early (in the middle of the body) or hold (the
        same, but it neither reads on nor hangs up until `let_go`)"""
        self.got, self.error, self.let_go = [], None, threading.Event()
        self.thread = threading.Thread(target=self.serve, args=(list(answers),), daemon=True)
        self.thread.start()

    def serve(self, answers):
        self.sock.settimeout(15)
        number = 0
        try:
            while answers:
                conn = self.ctx.wrap_socket(self.sock.accept()[0], server_side=True)
                conn.settimeout(15)
                number += 1
                f, how = conn.makefile("rb"), "keep"
                while answers and how == "keep":
                    head = b""
                    while not head.endswith(b"\r\n\r\n"):
                        line = f.readline()
                        if not line:
                            break
                        head += line
                    if not head:
                        break
                    data, how = answers.pop(0)
                    body = f.read(100) if how in ("early", "hold") else self.body(head, f)
                    self.got.append((number, head, body))
                    for i in range(0, len(data), 7 if len(data) < 300 else 1000):  # in pieces
                        conn.sendall(data[i:i + (7 if len(data) < 300 else 1000)])
                    if how == "hold":
                        self.let_go.wait(30)
                f.close()
                conn.close()
        except Exception as exc:
            self.error = exc

    @staticmethod
    def body(head, f):
        m = re.search(rb"Content-Length: (\d+)", head)
        if m:
            return f.read(int(m[1]))
        out = b""
        while size := int(f.readline(), 16):
            assert size <= 0x10000
            out += f.read(size)
            assert f.read(2) == b"\r\n"
        assert f.readline() == b"\r\n"
        return out


def answer(status, body=b"", extra=""):
    return f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\n{extra}\r\n".encode() + body


@unittest.skipUnless(SHARE and SHARE.exists(), "the examples are not built")
class SameHttp(unittest.TestCase):
    maxDiff = 6000

    def setUp(self):
        self.rnd = random.Random(f"{SEED} {self.id()}")
        self.addCleanup(lambda: self._outcome.success or print(f"SAME_SEED={SEED}"))
        self.tmp = Path(tempfile.mkdtemp(prefix="same-http-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def closing(self, thing):
        self.addCleanup(thing.close)
        return thing

    def folder(self, name):
        p = self.tmp / name
        p.mkdir()
        return p

    def files(self, size=300_000):
        d = self.folder(f"files-{self.rnd.random()}")
        (d / "Фото 1.jpg").write_bytes(self.rnd.randbytes(self.rnd.randrange(size)))
        (d / "текст.txt").write_bytes(b"line\n" * self.rnd.randrange(size // 5))
        (d / "folder" / "sub").mkdir(parents=True)
        (d / "folder" / "sub" / "empty").touch()
        return sorted(d.iterdir())

    def rust(self, answer="yes", name="rust"):
        d = self.folder(name)
        s = self.closing(Share("serve", dir=str(d), name="Air Ж", answer=answer))
        s.port = s.get("port")["port"]
        return s, d

    # -------------------------------------------------------------------------------------- lists

    def value(self, depth=0):
        r = self.rnd
        kind = r.randrange(11 if depth < 4 else 8)
        if kind < 2:
            return "".join(r.choice("abc é中😀&<>\n") for _ in range(r.choice((0, 3, 14, 15, 16, 300))))
        if kind == 2:
            return r.choice((0, 1, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**63 - 1, 2**63, 2**64 - 1, -1, -300, -2**63))
        if kind == 3:
            return r.random() < 0.5
        if kind == 4:
            return r.choice((0.5, -1e300, 3.0))
        if kind == 5:
            return r.randbytes(r.choice((0, 1, 14, 15, 255, 256, 70000 if depth < 2 else 20)))
        if kind == 6:
            return datetime.datetime(2001 + r.randrange(40), 1 + r.randrange(12), 3)
        if kind == 7:
            return plistlib.UID(r.choice((0, 255, 256, 70000, 2**32)))
        if kind == 8:
            return [self.value(depth + 1) for _ in range(r.choice((0, 2, 5, 20)))]
        return {self.rnd.choice(("a", "ключ", "FileName", "")) + str(i): self.value(depth + 1) for i in range(r.choice((0, 2, 5, 20)))}

    def test_lists(self):
        probe = self.closing(Probe())
        read = 0
        for _ in range(40 * ROUNDS):
            data = plistlib.dumps(self.value(), fmt=plistlib.FMT_BINARY)
            self.assertEqual(probe("plist", data=data.hex()), data.hex())
            for _ in range(5):  # broken ones: refused, or read the same
                broken = bytearray(data)
                for _ in range(self.rnd.randrange(1, 4)):
                    broken[self.rnd.randrange(len(broken))] = self.rnd.randrange(256)
                broken = bytes(broken[:self.rnd.choice((len(data), self.rnd.randrange(len(data))))])
                try:
                    got = bytes.fromhex(probe("plist", data=broken.hex()))
                except ValueError:
                    continue
                read += 1
                try:
                    want = plistlib.loads(broken)
                except Exception:
                    continue  # dates before the year 1 and the like: Python has no such value
                # Through Python as well: it cuts the times of dates to microseconds
                self.assertEqual(spelled(plistlib.loads(got)), spelled(want), broken.hex())
        self.assertGreater(read, 10)
        for url in ("https://a.b/?x=1&y=<2>", "http://ж.рф/\r\n\ttab", "", "a\"b'c"):
            data = continuity.build_webloc_bytes(url)
            self.assertEqual(probe("webloc", url=url).encode(), data)
            for form in (data, plistlib.dumps({"URL": url, "x": [1, {}]}, fmt=plistlib.FMT_BINARY), plistlib.dumps({"x": [], "z": b"abc", "URL": url})):
                self.assertEqual(probe("webloc_url", data=form.hex()), continuity.parse_webloc_bytes(form))

    # ------------------------------------------------------------------------------------ servers

    def chunks(self, body):
        """The body in chunks of all sizes, written in all the ways that are allowed"""
        r, out = self.rnd, bytearray()
        at = 0
        while at < len(body):
            n = r.choice((1, 10, 1000, 65536, 300000))
            piece = body[at:at + n]
            at += n
            out += f"{len(piece):{r.choice(('x', 'X', '08x'))}}".encode() + r.choice((b"", b"", b";name=value", b" ")) + r.choice((b"\r\n", b"\r\n", b"\n"))
            out += piece + b"\r\n"
        return bytes(out + b"0\r\n" + r.choice((b"", b"", b"X-Trailer: 1\r\n")) + b"\r\n")

    def request(self, path, body, headers=(), how=None):
        """One request. how: length, chunked"""
        r = self.rnd
        how = how or r.choice(("length", "chunked"))
        lines = [f"POST {path} HTTP/1.1", "Host: x", *headers]
        if how == "length":
            lines.append(r.choice(("Content-Length: ", "content-length:")) + str(len(body)))
        else:
            lines.append("Transfer-Encoding: " + r.choice(("chunked", "Chunked")))
            body = self.chunks(body)
        return "\r\n".join(lines).encode() + b"\r\n\r\n" + body

    def ask_body(self):
        r = self.rnd
        req = {"SenderComputerName": r.choice(("Phone", "", "Телефон")), "SenderModelName": "iPhone18,1", "SenderID": "abc",
               "Files": [{"FileName": f"{i}.jpg", "FileBomPath": f"./{i}.jpg", "FileSize": r.choice((0, 5000)), "FileIsDirectory": False,
                          "Nested": {"a": [1, 2.5]}, **({"FileIcon": b"\xff\xd8icon"} if r.random() < 0.3 else {})} for i in range(r.randrange(4))]}
        if r.random() < 0.3:
            req["Items"] = ["https://example.org", {"URL": "https://example.org/2"}]
        if r.random() < 0.3:
            req["FileIcon"] = r.randbytes(50)
        if r.random() < 0.3:
            req["TransferID"] = "T1"
        return plistlib.dumps(req, fmt=r.choice((plistlib.FMT_BINARY, plistlib.FMT_BINARY, plistlib.FMT_XML)))

    def upload(self):
        r = self.rnd
        body = odc([(f"{i} é.bin", 0o100644, r.randbytes(r.choice((0, 10, 5000, 200000)))) for i in range(r.randrange(1, 4))])
        kind = r.random()
        headers = ["Content-Type: application/x-cpio"]
        if kind < 0.3:
            body = gzip.compress(body)
        elif kind < 0.6:
            d = self.folder(f"up-{r.random()}")
            for i in range(2):
                (d / f"f{i}").write_bytes(r.randbytes(1000) * r.randrange(300))
            body = b"".join(archive.iter_share_archive_frames(sorted(d.iterdir())))
            headers = ["Content-Type: application/x-dvzip", f"TotalBytes: {len(body)}"]
        kind = r.random()
        if kind < 0.1:
            body = body[:r.randrange(len(body))]
        elif kind < 0.2:
            body = r.randbytes(300)
        elif kind < 0.3:
            body += bytes(r.choice((1, 600)))
        return self.request("/Upload", body, headers)

    def strange(self):
        """Requests that are answered with an error, which ends the connection"""
        return self.rnd.choice((
            b"GET / HTTP/1.1\r\n\r\n",
            b"POST /Discover HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
            b"POST /Discover HTTP/1.1\r\nContent-Length: x\r\n\r\n",
            b"POST /Ask HTTP/1.1\r\nContent-Length: 99999999999\r\n\r\n",
            b"POST /Upload HTTP/1.1\r\nContent-Length: 9999999999999999\r\n\r\n",
            b"POST /Discover HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nxyz\r\n",
            b"POST /Discover HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabcd\r\n",
            b"POST /Discover HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\nab\r\n0\r\n\r\n",
            b"POST /Discover HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
            b"POST /Discover HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n11111111111111111\r\n",
            b"POST /Discover HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" + b"1" * 9000,
        ))

    def script(self):
        r, parts = self.rnd, []
        for _ in range(r.randrange(1, 5)):
            kind = r.random()
            if kind < 0.2:
                parts.append(self.request("/Discover", r.choice((b"", plistlib.dumps({})))))
            elif kind < 0.35:
                parts.append(self.request("/Ask", self.ask_body(), ["Expect: 100-continue"] * (r.random() < 0.3)))
            elif kind < 0.75:
                parts += [self.request("/Ask", self.ask_body()), self.upload()]
            elif kind < 0.8:
                parts.append(self.upload())  # there may be no yes for it
            elif kind < 0.85:
                parts.append(self.request("/Ask", r.choice((b"junk", b"bplist00", plistlib.dumps([1])))))
            elif kind < 0.9:
                parts.append(self.request("/Upload", b""))
            elif kind < 0.95:
                parts.append(self.request("/Other", b"abc"))
            else:
                parts.append(self.strange())
        last = b"POST /Discover HTTP/1.1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        return b"".join(parts) + last, r.choice((1, 3, 30))

    def talk(self, port, data, pieces, seed):
        """Send this and read until the server hangs up: the answers"""
        rnd = random.Random(seed)
        cuts = sorted(rnd.randrange(len(data)) for _ in range(pieces - 1))
        sock = CLIENT_TLS.wrap_socket(socket.create_connection(("::1", port), timeout=15))
        sock.setblocking(False)  # one thread for both ways: two in one SSLSocket now and then lose data
        got = bytearray()
        left = [memoryview(data)[a:b] for a, b in zip([0, *cuts], [*cuts, len(data)])]
        end = time.monotonic() + 15
        while True:
            self.assertLess(time.monotonic(), end, "the server does not hang up")
            wait = [[sock], [sock] if left else [], [], 1]
            try:
                if left:
                    left[0] = left[0][sock.send(left[0]):]
                    if not left[0]:
                        left.pop(0)
                    wait[3] = 0
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                pass
            except (ConnectionError, ssl.SSLError):
                left = []  # it hung up already: what it said before is what counts
            try:
                while piece := sock.recv(65536):
                    got.extend(piece)
                break
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                select.select(*wait)
            except (ConnectionError, ssl.SSLError):
                break
        sock.close()
        out = []
        while got:
            head, _, rest = bytes(got).partition(b"\r\n\r\n")
            status = int(head.split()[1])
            length = int(re.search(rb"(?i)content-length: *(\d+)|$", head)[1] or 0)
            body = rest[:length]
            got = rest[length:]
            out.append([status, None if status == 501 else body.hex(), b"connection: close" in head.lower()])
        return out

    def events(self, side, last=None):
        """What happened since the last look, up to an event of this kind; except the texts of errors"""
        out = []
        while True:
            try:
                e = side.lines.get(timeout=10) if last else side.lines.get_nowait()
            except queue.Empty:
                self.assertIsNone(last)
                return out
            if last and last in e:
                return out
            if "ask" in e: # the service keeps no more of a file than this
                files = [{k: v for k, v in f.items() if k in ("FileName", "FileType", "FileBomPath", "FileIsDirectory", "FileSize")} for f in e["ask"][4]]
                e = {**e, "ask": [*e["ask"][:4], files, *e["ask"][5:]]}
            out.append({**e, "error": bool(e["error"])} if "ended" in e else e)

    def test_servers_1(self):
        self.servers()

    def test_servers_2(self):
        self.servers()

    def test_servers_3(self):
        self.servers()

    def test_servers_4(self):
        self.servers()

    def servers(self):
        rust, rust_dir = self.rust()
        python_dir = self.folder("python")
        python = self.closing(Python(python_dir, self.tmp / "tls"))
        statuses = {}
        for i in self.rounds(15, {200, 400, 401}, statuses):
            data, pieces = self.script()
            seed = self.rnd.random()
            want, got = [], []
            sides = [threading.Thread(target=lambda out=out, port=port: out.extend(self.talk(port, data, pieces, seed)))
                     for out, port in ((want, python.port), (got, rust.port))]
            [t.start() for t in sides]
            [t.join() for t in sides]
            self.assertEqual(got, want, (i, data[:2000]))
            # All of it is said before the connection ends. A yes that was not used would hold for the next
            # connection from the same address: start afresh.
            python.srv.uploads._grants.clear()
            rust.say("forget")
            self.assertEqual(self.events(rust, "forgot"), self.events(python), (i, data[:2000]))
            self.assertEqual([(k, v[:2]) for k, v in tree(rust_dir).items()], [(k, v[:2]) for k, v in tree(python_dir).items()])
            for s, *_ in want:
                statuses[s] = statuses.get(s, 0) + 1

    def rounds(self, n, wanted, seen):
        """So many times, and on until all that is wanted was seen"""
        for i in itertools.count():
            if i >= n * ROUNDS and wanted <= set(seen):
                return
            self.assertLess(i, 10 * n * ROUNDS, "the scripts are too tame")
            yield i

    # ------------------------------------------------------------------------------------ clients

    def run_python(self, port, paths, timeout=10.0):
        c = ShareClient(ipv6="::1", port=port, sender_name="Phone", sender_model="iPhone", sender_id="0123456789ab", timeout=timeout)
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

    def run_rust(self, port, paths, timeout=10.0):
        s = Share("send", port=port, paths=[str(p) for p in paths], timeout=timeout)
        try:
            e = s.get("ok", "failed")
        finally:
            s.close()
        if "ok" in e:
            return "ok"
        return e["failed"] if e["kind"] == "bad" and ("failed with HTTP" in e["failed"] or "space" in e["failed"]) else e["kind"]

    def test_clients(self):
        rec = self.closing(Recorder(self.tmp / "tls"))
        info = plistlib.dumps({"ReceiverComputerName": "Phone", "ReceiverModelName": "iPhone"}, fmt=plistlib.FMT_BINARY)
        yes, ok = answer(200, info), answer(200)
        chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n" % (len(info), info)
        paths = self.files()
        for name, answers in {
            "plain": [(yes, "keep"), (yes, "keep"), (ok, "keep")],
            "chunked": [(chunked, "keep"), (chunked, "keep"), (chunked, "keep")],
            "until the end": [(b"HTTP/1.1 200 OK\r\n\r\n" + info, "close"), (yes, "keep"), (b"HTTP/1.0 200 OK\r\n\r\n", "close")],
            "continue": [(b"HTTP/1.1 100 Continue\r\n\r\n" + yes, "keep"), (yes, "keep"), (ok, "keep")],
            "close after yes": [(yes, "keep"), (answer(200, info, "Connection: close\r\n"), "close"), (ok, "keep")],
            "silent close after yes": [(yes, "keep"), (yes, "close"), (ok, "keep")],
            "no": [(yes, "keep"), (answer(401), "keep")],
            "no, and gone": [(yes, "keep"), (answer(401, extra="Connection: close\r\n"), "close")],
            "discover fails": [(answer(500), "keep")],
            "upload fails": [(yes, "keep"), (yes, "keep"), (answer(400), "close")],
            "full": [(yes, "keep"), (yes, "keep"), (answer(507), "close")],
            "gone without a word": [(yes, "keep"), (b"", "close")],
            "nonsense": [(yes, "keep"), (b"hello\r\n\r\n", "close")],
        }.items():
            with self.subTest(name):
                seen = []
                for run in (self.run_python, self.run_rust):
                    rec.run(answers)
                    result = run(rec.port, paths)
                    if name == "silent close after yes":
                        # The upload finds the connection closed or not, as it happens; one more try is not made
                        self.assertIn(result, ("ConnectionReset", "BrokenPipe"))
                        socket.create_connection(("::1", rec.port)).close()
                        rec.thread.join(10)
                        break
                    rec.thread.join(10)
                    self.assertIsNone(rec.error)
                    got = []
                    for number, head, body in rec.got:
                        if b"/Upload" in head:
                            into = self.folder(f"got-{self.rnd.random()}")
                            archive.extract_share_archive(body, into)
                            body = tree(into)
                        got.append((number, head, body))
                    seen.append((result, got))
                if len(seen) == 2:
                    self.assertEqual(seen[1], seen[0])

    def test_refused_in_the_middle(self):
        """The disk of the receiver is full: it says so and hangs up while we send."""
        rec = self.closing(Recorder(self.tmp / "tls"))
        info = answer(200, plistlib.dumps({}, fmt=plistlib.FMT_BINARY))
        big = self.tmp / "big.bin"
        big.write_bytes(os.urandom(1 << 20) * 60)
        for run in (self.run_python, self.run_rust):
            rec.run([(info, "keep"), (info, "keep"), (answer(507), "early")])
            # On one computer the answer can be lost with the connection; that must be all that can happen
            self.assertIn(run(rec.port, [big]), ("The other device has not enough free space", "ConnectionReset"))
            rec.thread.join(10)

    def test_refused_and_left_standing(self):
        """It says no in the middle, and then neither reads what we send nor hangs up."""
        rec = self.closing(Recorder(self.tmp / "tls"))
        info = answer(200, plistlib.dumps({}, fmt=plistlib.FMT_BINARY))
        big = self.tmp / "big.bin"
        big.write_bytes(os.urandom(1 << 20) * 60)
        rec.run([(info, "keep"), (info, "keep"), (b"HTTP/1.1 100 Continue\r\n\r\n" + answer(507), "hold")])
        began = time.monotonic()
        self.assertEqual(self.run_rust(rec.port, [big]), "The other device has not enough free space")
        self.assertLess(time.monotonic() - began, 5)
        rec.let_go.set()
        rec.thread.join(10)
        self.assertIsNone(rec.error)

    def test_an_answer_that_never_comes(self):
        """Every "go on" is something, but the time is for the answer."""
        rec = self.closing(Recorder(self.tmp / "tls"))
        go_on = b"HTTP/1.1 100 Continue\r\n\r\n"

        def drip():
            conn = rec.ctx.wrap_socket(rec.sock.accept()[0], server_side=True)
            try:
                for _ in range(100):
                    conn.sendall(go_on)
                    time.sleep(0.1)
            except OSError:
                pass
            conn.close()
        t = threading.Thread(target=drip)
        t.start()
        began = time.monotonic()
        self.assertEqual(self.run_rust(rec.port, self.files(), 1.0), "TimedOut")
        self.assertLess(time.monotonic() - began, 4)
        t.join(12)

    # --------------------------------------------------------------------------------- both ways

    def test_transfers(self):
        for i in range(2 * ROUNDS):
            paths = self.files(3_000_000)
            want = {}
            for p in paths:
                want.update({k: v[:2] for k, v in tree(p.parent).items()})
            rust, rust_dir = self.rust(name=f"rust-{i}")
            python_dir = self.folder(f"python-{i}")
            python = Python(python_dir, self.tmp / "tls")
            try:
                for run, side, folder in ((self.run_python, rust, rust_dir), (self.run_rust, python, python_dir), (self.run_rust, rust, rust_dir)):
                    self.assertEqual(run(side.port, paths), "ok")
                    self.assertTrue(self.wait(lambda: [e for e in self.events(side) if e.get("ended")]))
                    self.assertEqual({k: v[:2] for k, v in tree(folder).items()}, want)
                    for p in folder.iterdir():
                        shutil.rmtree(p) if p.is_dir() else p.unlink()
            finally:
                python.close()
                rust.close()

    def wait(self, what, timeout=10):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if got := what():
                return got
            time.sleep(0.02)
        return None

    def test_no(self):
        rust, _ = self.rust("no")
        python = self.closing(Python(self.folder("python"), self.tmp / "tls", "no"))
        paths = self.files()
        self.assertEqual([self.run_python(rust.port, paths), self.run_rust(python.port, paths), self.run_rust(rust.port, paths)], ["declined"] * 3)

    def test_the_sender_gives_up(self):
        """While it waits for the person at the other end"""
        rust, _ = self.rust("wait")
        paths = self.files()
        python = ShareClient(ipv6="::1", port=rust.port, timeout=10.0)
        t = threading.Thread(target=lambda: self.assertRaises(Exception, python.send_files, paths))
        t.start()
        rust.get("ask")
        began = time.monotonic()
        python.abort()
        rust.get("gone")
        t.join(5)
        sender = self.closing(Share("send", port=rust.port, paths=[str(p) for p in paths]))
        rust.get("ask")
        sender.say("stop")
        self.assertEqual(sender.get("failed")["kind"], "cancelled")
        rust.get("gone")
        self.assertLess(time.monotonic() - began, 3)

    def test_the_receiver_cancels(self):
        rust, folder = self.rust()
        big = self.tmp / "big.bin"
        big.write_bytes(os.urandom(1 << 20) * 400)
        for run in (self.run_python, self.run_rust):
            result = []
            t = threading.Thread(target=lambda: result.append(run(rust.port, [big])))
            t.start()
            rust.get("started")
            rust.say("cancel")
            end = rust.get("ended")
            self.assertEqual((end["ended"], end["error"]), (False, "cancelled"))
            t.join(10)
            self.assertIn(result[0], ("ConnectionReset", "BrokenPipe", "UnexpectedEof", "bad"))
            self.assertEqual(tree(folder), {})

    @unittest.skipUnless(sys.platform == "linux", "it reads /proc")
    def test_what_strangers_can_hold(self):
        """Requests as big as they may be, which never end; and nothing of them stays."""
        rust, _ = self.rust()

        def memory():
            return int(re.search(r"VmRSS:\s+(\d+)", Path(f"/proc/{rust.p.pid}/status").read_text())[1]) // 1024

        def big(held):
            sock = CLIENT_TLS.wrap_socket(socket.create_connection(("::1", rust.port), timeout=15))
            held.append(sock)
            try:
                sock.sendall(b"POST /Ask HTTP/1.1\r\nContent-Length: 16777216\r\n\r\n" + bytes(16777000))
            except OSError:
                pass  # there is no room for that many
        seen = []
        for _ in range(3):
            held = []
            threads = [threading.Thread(target=big, args=(held,)) for _ in range(12)]
            [t.start() for t in threads]
            [t.join() for t in threads]
            time.sleep(0.5)
            seen.append(memory())
            [s.close() for s in held]
            time.sleep(0.5)
        self.assertLess(max(seen), 110)
        self.assertLess(memory(), 45)

    def test_stopping_ends_every_connection(self):
        rust, _ = self.rust("wait")
        silent = [self.closing(socket.create_connection(("::1", rust.port))) for _ in range(3)]
        idle = self.closing(CLIENT_TLS.wrap_socket(socket.create_connection(("::1", rust.port))))
        idle.sendall(self.request("/Discover", b""))
        self.assertIn(b"200", idle.recv(1000))
        asks = self.closing(CLIENT_TLS.wrap_socket(socket.create_connection(("::1", rust.port))))
        asks.sendall(self.request("/Ask", self.ask_body()))
        rust.get("ask")
        rust.say("stop")
        both = rust.get("stopped", "gone") | rust.get("stopped", "gone")  # in either order
        self.assertTrue(both["gone"])
        self.assertLess(both["stopped"], 1)
        for s in (*silent, idle):
            s.settimeout(5)
            self.assertEqual(s.recv(100), b"")
        with self.assertRaises(ConnectionRefusedError):
            socket.create_connection(("::1", rust.port))

    def test_no_more_than_twelve_from_one(self):
        rust, _ = self.rust("wait")

        def connect():
            return self.closing(CLIENT_TLS.wrap_socket(socket.create_connection(("::1", rust.port), timeout=5)))

        def served(sock):
            sock.sendall(self.request("/Discover", b""))
            return b"200" in sock.recv(1000)
        # Those that say nothing make room, the oldest first
        silent = [self.closing(socket.create_connection(("::1", rust.port), timeout=5))]
        time.sleep(0.1)
        silent += [connect() for _ in range(11)]
        self.assertTrue(served(silent[1]))
        for closed in (silent[0], silent[2]):
            self.assertTrue(served(connect()))
            self.assertEqual(closed.recv(10), b"")
        self.assertTrue(served(silent[1]))
        # Those that wait for an answer do not
        asking = [connect() for _ in range(12)]
        for sock in asking:
            sock.sendall(self.request("/Ask", self.ask_body()))
            rust.get("ask")
        with self.assertRaises(OSError):
            served(connect())
        asking.pop().close()
        rust.get("gone")
        time.sleep(0.1)
        self.assertTrue(served(connect()))


if __name__ == "__main__":
    unittest.main()
