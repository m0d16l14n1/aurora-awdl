#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Transfer benchmark: a sender and a receiver process over an emulated AWDL link.

No root, no radio and no effect on the machine's network: the run re-executes itself in a private
user and network namespace, where the loopback gets the AWDL MTU and a netem queue (delay, slots,
loss). Sender and receiver are separate processes, as on a real link; the received file is compared
by SHA-256.

    tests/bench/bench_transfer.py                          # every transport and payload, no delay
    tests/bench/bench_transfer.py --netem "delay 20ms"     # 40 ms round trip
    tests/bench/bench_transfer.py --outage 3:12            # the link is dead from 3 s for 12 s
    tests/bench/bench_transfer.py --src OLD_CHECKOUT       # the same run on another tree
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
from pathlib import Path
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve()
AWDL_MTU = 1484


def make_payload(path: Path, kind: str, size: int) -> None:
    """random: photos and video (does not compress); text: logs and source (does)."""
    rnd = random.Random(7)
    with path.open("wb") as fh:
        if kind == "random":
            left = size
            while left > 0:
                n = min(left, 1 << 20)
                fh.write(rnd.randbytes(n))
                left -= n
            return
        words = [rnd.randbytes(3).hex() for _ in range(4000)]
        block = bytearray()
        while len(block) < 4 << 20:
            block += (" ".join(rnd.choices(words, k=12)) + "\n").encode()
        left = size
        while left > 0:
            fh.write(block[:left])
            left -= len(block)


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def cpu() -> float:
    t = os.times()
    return t.user + t.system


def receiver(args) -> int:
    from types import SimpleNamespace
    from aurora_awdl.http_proto import ShareServer
    work = Path(args.work)
    done = threading.Event()
    got: list = []

    def on_upload(_id, paths, _remote) -> None:
        got.extend(paths)
        done.set()

    server = ShareServer(bind_ipv6="::1", port=0, ifindex=0, receive_dir=work / "in",
                         computer_name="bench", cert_dir=work / "tls", on_received_upload=on_upload)
    server.start()
    port = server.actual_port
    if args.transport == "h3":
        from aurora_awdl.quic import ShareQuicServer
        kwargs = {}
        ctx = SimpleNamespace(
            computer_name="bench", model_name="x", receive_dir=work / "in",
            ask_callback=lambda _o: True, on_received=None, on_received_from=None,
            on_received_upload=on_upload, on_upload_start=None, on_upload_progress=None,
            on_upload_end=None, keep_failed_dir=None, uploads=getattr(server, "uploads", None))
        q = ShareQuicServer("::1", "lo", 0, server.cert_path, server.key_path, ctx, **kwargs)
        q.start()
        port = q.actual_port
    # The service watches the link for new neighbours while it receives
    from aurora_awdl.awdl import NeighborLearner
    NeighborLearner("lo").start()
    c0 = cpu()
    print(json.dumps({"port": port}), flush=True)
    ok = done.wait(args.timeout)
    c1 = cpu()
    print(json.dumps({"ok": ok, "cpu": c1 - c0,
                      "sha": sha(got[0]) if got else "", "files": len(got)}), flush=True)
    sys.stdin.readline()  # the sender still wants its answer
    return 0


def one(args, transport: str, payload: Path, kind: str) -> dict:
    from aurora_awdl.http_proto import ShareClient
    work = Path(tempfile.mkdtemp(prefix="recv-", dir=args.work))
    rx = subprocess.Popen(
        [sys.executable, str(HERE), "--role", "receiver", "--src", args.src, "--work", str(work),
         "--transport", transport, "--timeout", str(args.timeout)],
        stdout=subprocess.PIPE, stdin=subprocess.PIPE, text=True)
    port = json.loads(rx.stdout.readline())["port"]
    cls = ShareClient
    if transport == "h3":
        from aurora_awdl.quic import make_quic_client
        cls = make_quic_client(ShareClient, "lo")
    client = cls(ipv6="::1", port=port, sender_name="bench-sender", timeout=30.0)
    err = ""
    size = payload.stat().st_size
    timer = None
    if args.outage:
        start, length = (float(x) for x in args.outage.split(":"))
        base = args.netem or "delay 1ms"

        def cut() -> None:
            tc("change", "loss 100% " + base)
            time.sleep(length)
            tc("change", base)
        timer = threading.Timer(start, cut)
        timer.daemon = True
        timer.start()
    c0, t0 = cpu(), time.monotonic()
    try:
        client.discover()
        if not client.ask([payload]):
            raise RuntimeError("declined")
        t0, c0 = time.monotonic(), cpu()
        client.upload([payload])
    except Exception as exc:  # noqa: BLE001 - a failed run is a result
        err = f"{type(exc).__name__}: {exc}"
    took = time.monotonic() - t0
    c1 = cpu()
    if err:
        rx.kill()
        res = {"ok": False, "cpu": 0.0, "sha": ""}
    else:
        res = json.loads(rx.stdout.readline())
        rx.stdin.write("\n")
        rx.stdin.flush()
        rx.wait(10)
    client.close()
    shutil.rmtree(work, ignore_errors=True)
    good = bool(res["ok"]) and res["sha"] == args.shas[str(payload)]
    return {"transport": transport, "payload": kind, "seconds": round(took, 2),
            "MB/s": round(size / took / 1e6, 1), "tx cpu s": round(c1 - c0, 2),
            "rx cpu s": round(res["cpu"], 2), "ok": good, "error": err}


def tc(verb: str, spec: str) -> None:
    subprocess.run(["tc", "qdisc", verb, "dev", "lo", "root", "netem", *spec.split(), "limit", "100000"],
                   check=True)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--src", default=str(HERE.parents[2]), help="checkout to test (default: this one)")
    p.add_argument("--transport", action="append", choices=("https", "h3"))
    p.add_argument("--payload", action="append", choices=("random", "text"))
    p.add_argument("--size", type=int, default=128, help="MB")
    p.add_argument("--runs", type=int, default=1)
    p.add_argument("--netem", default="", help='netem arguments, e.g. "delay 20ms slot 60ms 60ms"')
    p.add_argument("--outage", default="", metavar="START:LENGTH", help="cut the link (seconds)")
    p.add_argument("--timeout", type=float, default=120.0)
    p.add_argument("--json", action="store_true")
    p.add_argument("--role", default="main", choices=("main", "inner", "receiver"), help=argparse.SUPPRESS)
    p.add_argument("--work", default="", help=argparse.SUPPRESS)
    args = p.parse_args()
    sys.path.insert(0, args.src)
    logging.basicConfig(level=logging.WARNING)
    if args.role == "main":
        return subprocess.call(["unshare", "-Urn", sys.executable, str(HERE), "--role", "inner", *sys.argv[1:]])
    if args.role == "receiver":
        args.transport = args.transport[0]
        return receiver(args)
    subprocess.run(["ip", "link", "set", "lo", "mtu", str(AWDL_MTU), "up"], check=True)
    if args.netem or args.outage:
        tc("add", args.netem or "delay 1ms")
    out = []
    with tempfile.TemporaryDirectory(prefix="awdl-bench-") as tmp:
        args.work = tmp
        args.shas = {}
        files = {}
        for kind in args.payload or ["random", "text"]:
            files[kind] = Path(tmp) / f"{kind}.bin"
            make_payload(files[kind], kind, args.size * 1_000_000)
            args.shas[str(files[kind])] = sha(files[kind])
        for transport in args.transport or ["https", "h3"]:
            for kind, path in files.items():
                for _ in range(args.runs):
                    r = one(args, transport, path, kind)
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
