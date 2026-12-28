#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Transfer benchmark: a sender and a receiver over an emulated AWDL link.

No root, no radio and no effect on the machine's network: the run re-executes itself in a private
user and network namespace, where the loopback gets the AWDL MTU and a netem queue (delay, slots,
loss). Sender and receiver are processes of their own, as on a real link: both are
service/examples/share.rs, built with "cargo build --release --example share". The received file is
compared by SHA-256.

    tests/bench/bench_transfer.py                          # both transports and payloads, no delay
    tests/bench/bench_transfer.py --netem "delay 20ms"     # 40 ms round trip
    tests/bench/bench_transfer.py --outage 3:12            # the link is dead from 3 s for 12 s
    tests/bench/bench_transfer.py --program OTHER/share    # the same run with another build
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tests.tools import built  # noqa: E402

AWDL_MTU = 1484


def make_payload(path: Path, kind: str, size: int) -> None:
    """random: photos and video (does not compress); text: logs and source (does)."""
    rnd = random.Random(7)
    if kind == "random":
        block = rnd.randbytes(4 << 20)  # farther back than gzip looks
    else:
        words = [rnd.randbytes(3).hex() for _ in range(4000)]
        block = b"".join((" ".join(rnd.choices(words, k=12)) + "\n").encode() for _ in range(50_000))
    with path.open("wb") as fh:
        for at in range(0, size, len(block)):
            fh.write(block[:size - at])


def sha(path: Path) -> str:
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def tc(verb: str, spec: str) -> None:
    subprocess.run(["tc", "qdisc", verb, "dev", "lo", "root", "netem", *spec.split(), "limit", "100000"], check=True)


def outage(when: str, base: str) -> None:
    start, length = (float(x) for x in when.split(":"))

    def cut() -> None:
        tc("change", "loss 100% " + base)
        time.sleep(length)
        tc("change", base)
    timer = threading.Timer(start, cut)
    timer.daemon = True
    timer.start()


class Share:
    def __init__(self, program: str, what: str, how: dict):
        self.p = subprocess.Popen([program, what, json.dumps(how)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def until(self, *keys: str) -> dict:
        for line in self.p.stdout:
            said = json.loads(line)
            if any(k in said for k in keys):
                return said
        return {"error": "it ended"}

    def end(self) -> float:
        """The seconds of CPU that it took"""
        self.p.stdin.close()
        self.p.stdout.close()
        _, status, used = os.wait4(self.p.pid, 0)
        self.p.returncode = os.waitstatus_to_exitcode(status)
        return used.ru_utime + used.ru_stime


def one(args, transport: str, payload: Path, kind: str, want: str) -> dict:
    with tempfile.TemporaryDirectory(dir=args.work) as into:
        h3 = transport == "h3"
        receiver = Share(args.program, "serve", {"dir": into, "h3": h3})
        port = receiver.until("port")["port"]
        if args.outage:
            outage(args.outage, args.netem or "delay 1ms")
        sender = Share(args.program, "send", {"port": port, "paths": [str(payload)], "h3": h3, "timeout": args.timeout})
        sender.until("asking")
        began = time.monotonic()
        said = sender.until("ok", "failed")
        took = time.monotonic() - began
        got = receiver.until("files", "ended").get("files", []) if "ok" in said else []
        good = len(got) == 1 and sha(Path(into) / got[0]) == want
        return {"transport": transport, "payload": kind, "seconds": round(took, 2),
                "MB/s": round(payload.stat().st_size / took / 1e6, 1), "tx cpu s": round(sender.end(), 2),
                "rx cpu s": round(receiver.end(), 2), "ok": good,
                "error": said.get("failed") or said.get("error") or ("" if good else "not what was sent")}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--program", default=built("examples/share"), help="the built example (default: the newest here)")
    p.add_argument("--transport", action="append", choices=("https", "h3"))
    p.add_argument("--payload", action="append", choices=("random", "text"))
    p.add_argument("--size", type=int, default=128, help="MB")
    p.add_argument("--runs", type=int, default=1)
    p.add_argument("--netem", default="", help='netem arguments, e.g. "delay 20ms slot 60ms 60ms"')
    p.add_argument("--outage", default="", metavar="START:LENGTH", help="cut the link (seconds)")
    p.add_argument("--timeout", type=float, default=30.0, help="how long one side waits for the other")
    p.add_argument("--json", action="store_true")
    p.add_argument("--inner", action="store_true", help=argparse.SUPPRESS)
    args = p.parse_args()
    if not args.program:
        p.error("build it first: cargo build --release --example share, in service/")
    if not args.inner:
        return subprocess.call(["unshare", "-Urn", sys.executable, __file__, "--inner", *sys.argv[1:]])
    subprocess.run(["ip", "link", "set", "lo", "mtu", str(AWDL_MTU), "up"], check=True)
    if args.netem or args.outage:
        tc("add", args.netem or "delay 1ms")
    out = []
    with tempfile.TemporaryDirectory(prefix="awdl-bench-") as args.work:
        files = {}
        for kind in args.payload or ["random", "text"]:
            files[kind] = Path(args.work) / f"{kind}.bin"
            make_payload(files[kind], kind, args.size * 1_000_000)
        for transport in args.transport or ["https", "h3"]:
            for kind, path in files.items():
                for _ in range(args.runs):
                    r = one(args, transport, path, kind, sha(path))
                    out.append(r)
                    if not args.json:
                        print(f"{r['transport']:5} {r['payload']:6} {args.size:4} MB  {r['seconds']:7.2f} s "
                              f"{r['MB/s']:7.1f} MB/s  cpu tx {r['tx cpu s']:.2f} rx {r['rx cpu s']:.2f}  "
                              f"{'ok' if r['ok'] else 'FAILED ' + r['error']}", flush=True)
    if args.json:
        print(json.dumps(out))
    return 0 if all(r["ok"] for r in out) else 1


if __name__ == "__main__":
    sys.exit(main())
