# SPDX-License-Identifier: GPL-2.0-only
"""The second display and AirPlay against bad input, slow links and things that end early.

Rootless, no display and no AWDL: python3 -m unittest tests.test_media
"""

import http.client
import io
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from aurora_awdl import airplay, sidecar
from aurora_awdl.sidecar import DisplayServer, FrameHub, split_jpegs


def jpeg(payload: bytes) -> bytes:
    return b"\xff\xd8" + payload + b"\xff\xd9"


class Trickle(io.RawIOBase):
    """A pipe that gives what was written to it, in the pieces it was written in."""

    def __init__(self, pieces):
        self.pieces = list(pieces)

    def read1(self, _size):
        return self.pieces.pop(0) if self.pieces else b""


class SplitTests(unittest.TestCase):
    def test_pictures_survive_any_split(self):
        want = [jpeg(b"a" * 50), jpeg(b"b\xff\x00c"), jpeg(b"")]
        data = b"junk\xff" + want[0] + want[1] + b"\xff" + want[2]
        for size in (1, 2, 3, 7, len(data)):
            pieces = [data[i:i + size] for i in range(0, len(data), size)]
            self.assertEqual(list(split_jpegs(Trickle(pieces))), want, f"pieces of {size}")

    def test_a_picture_does_not_wait_for_the_next(self):
        rd, wr = socket.socketpair()
        self.addCleanup(rd.close)
        self.addCleanup(wr.close)
        rd.settimeout(5)
        pictures = split_jpegs(rd.makefile("rb"))
        wr.sendall(jpeg(b"x" * 70000))
        self.assertEqual(len(next(pictures)), 70004)


class NoCapture(FrameHub):
    """Pictures from the test, not from a screen."""

    def _capture(self):
        self._stop.wait()


class DisplayTests(unittest.TestCase):
    def serve(self, **args):
        args = {"ifname": "none", "port": 0, "source": "test", "enable_input": False, **args}
        with mock.patch.object(sidecar, "FrameHub", args.pop("hub", NoCapture)):
            srv = DisplayServer(**args)
        self.addCleanup(srv.stop)
        srv.start()
        return srv

    def connect(self, srv, rcvbuf=0):
        sock = socket.socket()
        if rcvbuf:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        sock.settimeout(10)
        sock.connect(("127.0.0.1", srv.actual_port))
        self.addCleanup(sock.close)
        return sock

    def stream(self, srv, **args):
        sock = self.connect(srv, **args)
        sock.sendall(b"GET /stream.mjpg HTTP/1.1\r\nHost: x\r\nCookie: aurora_disp=%s\r\n\r\n"
                     % srv.session_cookie.encode())
        return sock

    def post(self, srv, body, **headers):
        conn = http.client.HTTPConnection("127.0.0.1", srv.actual_port, timeout=5)
        self.addCleanup(conn.close)
        conn.request("POST", "/input", body=body,
                     headers={"Cookie": f"aurora_disp={srv.session_cookie}", **headers})
        return conn.getresponse().status

    def test_stream_ends_with_the_display(self):
        srv = self.serve()
        sock = self.stream(srv)
        srv.hub._publish(jpeg(b"last"))
        got = b""
        while b"last" not in got:
            got += sock.recv(65536)
        srv.stop()
        rest = b""
        while chunk := sock.recv(65536):
            rest += chunk
            self.assertLess(len(rest), 10000, "the last picture is sent again and again")

    def test_whole_picture_with_its_end_mark_at_once(self):
        srv = self.serve()
        sock = self.stream(srv)
        srv.hub._publish(jpeg(b"only one"))
        got = b""
        while not got.endswith(jpeg(b"only one") + b"\r\n--auroraframe\r\n"):
            got += sock.recv(65536)  # times out if the mark only comes with the next picture

    def test_slow_link_skips_pictures(self):
        """60 pictures/s of 100 KB into a link of some 2 MB/s: they must still be fresh."""
        srv = self.serve()
        sock = self.stream(srv, rcvbuf=65536)
        done = threading.Event()
        self.addCleanup(done.set)

        def camera():
            while not done.wait(1 / 60):
                srv.hub._publish(jpeg(b"T%.6f;" % time.monotonic() + b"x" * 100_000))

        threading.Thread(target=camera, daemon=True).start()
        ages, buf, end = [], b"", time.monotonic() + 3
        while time.monotonic() < end:
            buf += sock.recv(20_000)
            time.sleep(0.01)
            while (at := buf.find(b"\xff\xd9")) >= 0:
                ages.append(time.monotonic() - float(buf[:at].split(b"\xff\xd8T", 1)[1].split(b";")[0]))
                buf = buf[at + 2:]
        done.set()
        self.assertGreater(len(ages), 10)
        self.assertLess(sorted(ages)[len(ages) // 2], 0.5, f"pictures are old: {ages[-5:]}")

    def test_input(self):
        got = []
        srv = self.serve(on_input=got.append)
        events = [{"type": "down", "x": 0.1}, {"type": "move", "x": 0.2}, {"type": "up", "x": 0.3}]
        self.assertEqual(self.post(srv, json.dumps(events)), 204)
        self.assertEqual(got, events)
        self.assertEqual(self.post(srv, json.dumps({"type": "btn"})), 204)
        for body in (b"\xff", b"7", b"[" * 60000, json.dumps([{}] * 5000)):
            self.assertEqual(self.post(srv, body), 400, body[:10])
        self.assertEqual(self.post(srv, b"x", **{"Content-Length": "many"}), 400)
        self.assertEqual(self.post(srv, b" " * 100_000), 413)

    def test_events_with_nonsense_do_not_raise(self):
        tablet = sidecar.VirtualTablet()
        portal = sidecar.PortalVirtualDisplay()
        portal._active, portal.session_handle, portal.bus = True, "/s", mock.Mock()
        with mock.patch.object(tablet, "_emit"):
            tablet._fd = -1
            for ev in ({"type": "down", "x": "a", "y": None, "button": []},
                       {"type": "wheel", "deltaY": float("inf")}, {"type": "rel", "dx": {}}, {}):
                self.assertTrue(tablet.apply_event(ev))
                self.assertTrue(portal.apply_event(ev))
            tablet._fd = None

    def test_nothing_is_served_after_stop(self):
        srv = self.serve()
        conn = http.client.HTTPConnection("127.0.0.1", srv.actual_port, timeout=5)
        self.addCleanup(conn.close)
        head = {"Cookie": f"aurora_disp={srv.session_cookie}"}
        conn.request("GET", "/info", headers=head)
        self.assertFalse(json.loads(conn.getresponse().read())["over"])
        srv.stop()
        conn.request("GET", "/", headers=head)  # the connection from before
        self.assertEqual(conn.getresponse().status, 403)

    def test_saying_no_never_shows_the_screen(self):
        hub = mock.Mock(wraps=NoCapture)
        with mock.patch.object(sidecar.PortalVirtualDisplay, "start",
                               lambda portal, timeout: setattr(portal, "refused", True)):
            with self.assertRaisesRegex(RuntimeError, "not allowed"):
                self.serve(source="auto", hub=hub)

    def test_taken_port(self):
        with socket.create_server(("::", 0), family=socket.AF_INET6) as other:
            srv = self.serve(port=other.getsockname()[1])
            self.assertNotEqual(srv.actual_port, other.getsockname()[1])
            self.assertIn(f":{srv.actual_port}/pair/", srv.urls[0])


class CaptureTests(unittest.TestCase):
    ONE = ["sh", "-c", r"printf '\377\330x\377\331'"]

    def run_hub(self, hub, commands):
        ended = threading.Event()
        hub.on_end = ended.set
        hub._build_capture_cmd = lambda: commands.pop(0)
        self.addCleanup(hub.stop)
        with mock.patch.object(hub, "_run_spectacle_loop", side_effect=AssertionError("screenshot")):
            hub.start()
            return ended.wait(10)

    def test_ended_share_is_not_replaced(self):
        portal = SimpleNamespace(active=False, open_remote=mock.Mock())
        hub = FrameHub(portal=portal)
        self.assertTrue(self.run_hub(hub, [("portal-pipewire", self.ONE, ())]))
        self.assertTrue(hub.over)
        portal.open_remote.assert_not_called()

    def test_capture_that_died_comes_back(self):
        portal = SimpleNamespace(active=True, open_remote=lambda: True)
        hub = FrameHub(portal=portal)
        stay = ["sh", "-c", r"printf '\377\330y\377\331'; exec sleep 30"]
        with mock.patch.object(hub, "_finish", wraps=hub._finish) as finish:
            hub._build_capture_cmd = mock.Mock(side_effect=[
                ("portal-pipewire", self.ONE, ()), ("portal-pipewire", stay, ())])
            hub.start()
            end = time.monotonic() + 8
            while hub._seq < 2 and time.monotonic() < end:
                time.sleep(0.02)
            self.assertEqual(hub.latest(0), (2, jpeg(b"y")))
            finish.assert_not_called()
        start = time.monotonic()
        hub.stop()
        self.assertLess(time.monotonic() - start, 2)
        self.assertIsNone(hub._proc)

    def test_real_pipeline(self):
        """The capture command for the portal, with a test source in place of the screen."""
        hub = FrameHub(fps=20, portal=SimpleNamespace(active=True, pw_fd=0, node_id=1))
        with mock.patch.object(sidecar.shutil, "which", lambda name: "/usr/bin/" + name):
            _name, cmd, _fds = hub._build_capture_cmd()
        if not Path(cmd[0]).exists():
            self.skipTest("no gst-launch-1.0")
        at = cmd.index("!")
        cmd[2:at] = ["videotestsrc", "is-live=true", "!", "video/x-raw,framerate=60/1,width=640,height=400"]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(proc.communicate)
        self.addCleanup(proc.kill)
        pictures = split_jpegs(proc.stdout)
        if next(pictures, None) is None:
            self.fail(proc.stderr.read().decode())
        start = time.monotonic()
        for _ in range(20):
            next(pictures)
        self.assertAlmostEqual(time.monotonic() - start, 1.0, delta=0.3)


class AirPlayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def receiver(self):
        info = SimpleNamespace(name="lo", mac="02:00:00:00:00:01", ipv6_link_local="::1", ifindex=0)
        with mock.patch.object(airplay, "ensure_interface_up", return_value=info), \
                mock.patch.object(airplay, "LinkLocalMdns"):
            recv = airplay.AirPlayReceiver(port=0, save_dir=self.dir, ble=False, name="Test")
            recv.start()
        self.addCleanup(recv.stop)
        return recv

    def test_photo_and_limits(self):
        recv = self.receiver()
        client = airplay.AirPlayClient("::1", recv.actual_port)
        self.addCleanup(client.close)
        data = b"\x89PNG" + bytes(700_000)
        self.assertEqual(client.show_photo(data), 200)
        self.assertEqual(client.show_photo(b""), 200)
        self.assertEqual(sorted(p.stat().st_size for p in self.dir.iterdir()), [0, len(data)])
        for path, size, want in (("/photo", "9" * 15, 413), ("/play", "999999999", 413),
                                 ("/photo", "-1", 400), ("/play", "x", 400)):
            with self.subTest(path=path, size=size), \
                    socket.create_connection(("::1", recv.actual_port), 5) as sock:
                method = "PUT" if path == "/photo" else "POST"
                sock.sendall(f"{method} {path} HTTP/1.1\r\nContent-Length: {size}\r\n\r\n".encode())
                self.assertIn(b" %d " % want, sock.recv(4096).split(b"\r\n")[0])

    def test_half_a_photo_is_not_kept(self):
        recv = self.receiver()
        with socket.create_connection(("::1", recv.actual_port), 5) as sock:
            sock.sendall(b"PUT /photo HTTP/1.1\r\nContent-Length: 5000\r\n\r\n" + bytes(1000))
            sock.shutdown(socket.SHUT_WR)
            self.assertEqual(sock.recv(100), b"")
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_ranges(self):
        media = self.dir / "clip.mp4"
        media.write_bytes(b"0123456789")
        srv = airplay.LocalMediaServer(media, "127.0.0.1")
        srv.start()
        self.addCleanup(srv.stop)
        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
        self.addCleanup(conn.close)
        for spec, status, body in (("bytes=2-4", 206, b"234"), ("bytes=-3", 206, b"789"),
                                   ("bytes=7-", 206, b"789"), ("bytes=8-99", 206, b"89"),
                                   ("bytes=10-", 416, b""), ("bytes=5-2", 416, b""),
                                   ("bytes=a-b", 200, b"0123456789"), ("", 200, b"0123456789")):
            conn.request("GET", "/" + srv.url.split("/", 3)[3], headers={"Range": spec})
            answer = conn.getresponse()
            self.assertEqual((answer.status, answer.read()), (status, body), spec)

    def test_local_video_is_served_until_it_was_played(self):
        media = self.dir / "clip.mp4"
        media.write_bytes(b"video")
        infos = [{}, {"duration": 9.0, "position": 1.0}, {"duration": 9.0, "position": 8.9}]
        client = mock.Mock(playback_info=mock.Mock(side_effect=infos), play_url=mock.Mock(return_value=200))
        target = airplay.AirPlayTarget(name="TV", host="tv", port=7000, ipv4="127.0.0.1")
        with mock.patch.object(airplay, "AirPlayClient", return_value=client), \
                mock.patch.object(airplay.time, "sleep"):
            self.assertEqual(airplay.cast_media_to_target(target, str(media)), 200)
        self.assertEqual(client.playback_info.call_count, 3)

    def test_lan_search_keeps_what_it_found(self):
        line = (r'=;wlan0;IPv4;Caf\195\169\032TV\.;_airplay._tcp;local;tv.local;192.0.2.7;7000;'
                '"deviceid=AA" "model=TV"\n'
                '=;eth0;IPv6;x;_airplay._tcp;local;tv.local;fe80::7;7000;"deviceid=AA"\n')
        late = subprocess.TimeoutExpired("avahi-browse", 3, output=line.encode())
        with mock.patch.object(airplay.shutil, "which", return_value="avahi-browse"), \
                mock.patch.object(airplay.subprocess, "run", side_effect=late):
            found, = airplay.discover_lan_airplay()
        self.assertEqual((found.name, found.ipv4, found.display_addr()),
                         ("Café TV.", "192.0.2.7", "[fe80::7%eth0]:7000"))


if __name__ == "__main__":
    unittest.main()
