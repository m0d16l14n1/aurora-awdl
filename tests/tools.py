# SPDX-License-Identifier: GPL-2.0-only
"""What several tests need: the programs that cargo has built, and patience."""

import json
import os
from pathlib import Path
import subprocess
import threading
import time

ROOT = Path(__file__).resolve().parent.parent


def built(name):
    """The newest build of a program, or of an example as "examples/NAME". Empty if there is none."""
    own = os.environ.get("CARGO_TARGET_DIR")
    targets = [Path(own)] if own else [ROOT / "service/target", ROOT / "ui/core/target"]
    found = [p for t in targets for kind in ("debug", "release") if (p := t / kind / name).exists()]
    return str(max(found, key=lambda p: p.stat().st_mtime)) if found else ""


def wait_for(pred, what="it", timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if got := pred():
            return got
        time.sleep(0.01)
    raise AssertionError(f"timeout waiting for {what}")


class Device:
    """Another device nearby (service/examples/device.rs)"""

    def __init__(self, log=None, **how):
        self.p = subprocess.Popen([built("examples/device"), json.dumps(how)], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=log, text=True)
        self.events, self.answers, self.news = [], [], threading.Condition()
        self.asking = threading.Lock()
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self):
        for line in self.p.stdout:
            msg = json.loads(line)
            with self.news:
                if "event" in msg:
                    self.events.append(msg["event"])
                else:
                    self.answers.append(msg)
                self.news.notify_all()

    def do(self, op, **args):
        with self.asking, self.news:
            self.p.stdin.write(json.dumps({"op": op, **args}) + "\n")
            self.p.stdin.flush()
            assert self.news.wait_for(lambda: self.answers, 40), f"no answer to {op}"
            answer = self.answers.pop()
        if "error" in answer:
            raise OSError(answer["error"])
        return answer["ok"]

    def peers(self):
        return self.do("peers")

    def offers(self):
        return self.do("offers")

    def transfers(self):
        return self.do("transfers")

    def state(self):
        return self.do("state")

    def send(self, to, paths):
        return self.do("send", to=to, paths=[str(p) for p in paths])

    def cancel(self, transfer):
        return self.do("cancel", id=transfer)

    def set_enabled(self, on):
        self.do("on", on=on)

    def says(self, yes):
        """To requests. None: nothing."""
        self.do("accept", accept=yes)

    def close(self):
        self.p.stdin.close()
        code = self.p.wait(20)
        self.reader.join(5)
        self.p.stdout.close()
        return code
