# SPDX-License-Identifier: GPL-2.0-only
"""The way the interface talks to the service on Windows (docs/ipc.md), here over a Unix socket."""

import json
import os
import socket
import tempfile
import threading
import time
import unittest

from tests.ui_probe import Ui

PEER = {"id": "p1", "name": "Test iPhone", "model": "iPhone17,1", "kind": "phone", "resolved": True, "takes_files": True, "quic": True}


class Service:
    """The least a service has to do."""

    def __init__(self, path):
        self.path, self.calls, self.watchers, self.browsing = path, [], [], 0
        self.state = {"available": True, "wanted": True, "enabled": True, "status": "on", "detail": "", "receive_mode": "contacts",
                      "lasting_mode": "contacts", "until": 0, "name": "PC", "interface": "awdl0"}
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.bind(path)
        self.sock.listen()
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        with conn, conn.makefile("rw", encoding="utf-8") as f:
            msg = json.loads(f.readline())
            if msg.get("watch"):
                f.write(json.dumps({"all": {"state": self.state, "trusted": [], "contacts": [], "peers": [PEER], "offers": [],
                                            "transfers": []}}) + "\n")
                f.flush()
                self.watchers.append(conn)
                f.readline()
                return
            method, args = msg["call"], msg["args"]
            self.calls.append((method, args))
            answer = {"ok": "t1" if method.startswith("Send") else None}
            if method == "SetName":
                answer = {"error": "That name is taken"}
            f.write(json.dumps(answer) + "\n")
            f.flush()
            if method == "Browse":
                self.browsing += 1
                f.readline()  # it lasts as long as the connection
                self.browsing -= 1

    def signal(self, name, *args):
        for conn in self.watchers:
            conn.sendall((json.dumps({"signal": name, "args": args}) + "\n").encode())

    def close(self):
        self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()
        os.unlink(self.path)
        for conn in self.watchers:
            conn.shutdown(socket.SHUT_RDWR)
        self.watchers.clear()


class PipeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = tmp.name + "/awdl"

    def wait(self, pred, timeout=5):
        end = time.monotonic() + timeout
        while not (got := pred()):
            self.assertLess(time.monotonic(), end)
            time.sleep(0.01)
        return got

    def test_everything(self):
        ui = Ui({"backend": self.path})
        self.addCleanup(ui.close)
        self.wait(lambda: ui.part("main").get("page") == "problem")
        service = Service(self.path)
        self.wait(lambda: ui.part("main")["page"] == "ready")
        ui.do("view", name="main", on=True)
        self.wait(lambda: service.browsing == 1)
        ui.do("mode", mode="everyone", seconds=600)
        self.wait(lambda: ("SetReceiveMode", ["everyone", 600]) in service.calls)
        service.signal("StateChanged", {**service.state, "receive_mode": "everyone"})
        self.wait(lambda: ui.part("main")["mode"] == "everyone")
        ui.do("rename", name="X")
        self.assertEqual(self.wait(lambda: ui.said("toast"))[0]["text"], "That name is taken")
        ui.do("send", id="p1", files=[__file__])
        self.wait(lambda: ("SendPaths", ["p1", [__file__]]) in service.calls)
        ui.do("view", name="main", on=False)
        self.wait(lambda: service.browsing == 0, timeout=8)
        service.close()
        self.wait(lambda: ui.part("main")["page"] == "problem")
        service = Service(self.path)  # it comes back by itself
        self.wait(lambda: ui.part("main")["page"] == "ready")
        service.close()
