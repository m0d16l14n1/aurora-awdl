# SPDX-License-Identifier: GPL-2.0-only
"""The core of the interface without its window (ui/core/examples/probe.rs), for the tests."""

import json
import os
import subprocess
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def probe() -> str:
    """The interface's core without a window: cargo build --release --example probe, in ui/core."""
    target = Path(os.environ.get("CARGO_TARGET_DIR") or ROOT / "ui" / "core" / "target")
    built = [p for kind in ("release", "debug") if (p := target / kind / "examples" / "probe").exists()]
    return str(max(built, key=lambda p: p.stat().st_mtime)) if built else ""


class Ui:
    """The probe, and what it said last about everything."""

    def __init__(self, options):
        if not probe():
            raise unittest.SkipTest("ui/core has no probe built")
        opts = {"backend": "session", "desk": False, **options}
        self.p = subprocess.Popen([probe(), json.dumps(opts)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.events = []
        self.reader = threading.Thread(target=lambda: self.events.extend(map(json.loads, iter(self.p.stdout.readline, ""))))
        self.reader.start()

    def do(self, what, **args):
        self.p.stdin.write(f"{what} {json.dumps(args)}\n")
        self.p.stdin.flush()

    def said(self, kind):
        return [e for e in list(self.events) if e["t"] == kind]

    def part(self, name):
        for e in reversed(list(self.events)):
            if e.get("name") == name:
                return e["v"] if e["t"] == "part" else e["rows"]
        return {}

    def close(self):
        if not self.p.stdin.closed:
            self.p.stdin.close()
            self.p.wait(10)
            self.reader.join(10)
            self.p.stdout.close()
