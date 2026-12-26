# SPDX-License-Identifier: GPL-2.0-only
"""Lightweight D-Bus JSON bridge for the KDE Plasma 6 system tray popup (aurora-awdl-applet-ctl).

QML in a plasmoid has no D-Bus, only commands to run. `status` prints the state once; `wait REV`
prints it as soon as it differs from the one the popup has (its "rev"), and otherwise sleeps on
the service's signals. The popup runs one `wait` after another, so nothing runs while nothing
happens, and a request shows up at once. `wait REV open`, while the popup is open, also has the
service look for devices for as long as it runs.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time

from gi.repository import Gio, GLib

from .awdl import no_service

BUS_NAME = "org.aurora.Awdl1"
OBJECT_PATH = "/org/aurora/Awdl1"
IFACE = "org.aurora.Awdl1"
PROMPT_MS = 120000


def _unpack(val):
    if isinstance(val, GLib.Variant):
        return _unpack(val.unpack())
    if isinstance(val, dict):
        return {str(k): _unpack(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_unpack(v) for v in val]
    if isinstance(val, (bytes, bytearray)):
        return ""
    return val


def _proxy() -> Gio.DBusProxy:
    bus = Gio.BusType.SESSION if os.environ.get("AURORA_AWDL_BUS") == "session" else Gio.BusType.SYSTEM
    return Gio.DBusProxy.new_for_bus_sync(
        bus, Gio.DBusProxyFlags.DO_NOT_AUTO_START_AT_CONSTRUCTION, None,
        BUS_NAME, OBJECT_PATH, IFACE, None,
    )


def _call(proxy: Gio.DBusProxy, method: str, args=None, timeout_ms: int = 5000):
    out = proxy.call_sync(method, args, Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION, timeout_ms, None)
    return _unpack(out) if out is not None else None


def cmd_status(p: Gio.DBusProxy | None = None) -> dict:
    st = _status(p)
    st["rev"] = revision(st)
    return st


def revision(st: dict, progress: bool = True) -> str:
    """Identifies a state; without `progress`, two that differ only in bytes done are the same."""
    skip = {"rev", "remaining", "expires_in"} | (set() if progress else {"done", "total"})

    def strip(v):
        if isinstance(v, dict):
            return {k: strip(x) for k, x in v.items() if k not in skip}
        return [strip(x) for x in v] if isinstance(v, list) else v
    data = json.dumps(strip(st), sort_keys=True, default=str).encode()
    return hashlib.sha256(data).hexdigest()[:16]


def cmd_wait(rev: str, progress: bool, timeout: float = 240.0, interval: float = 0.8) -> dict:
    """The state once it is not `rev` (as revision() gives it for this `progress`), or after
    `timeout` seconds. Progress alone is reported at most every `interval` seconds."""
    p = _proxy()
    loop = GLib.MainLoop()
    p.connect("g-signal", lambda *_: loop.quit())
    p.connect("notify::g-name-owner", lambda *_: loop.quit())
    start = time.monotonic()
    looking = ""  # the service we asked to look for devices; it stops soon after this process ends
    while True:
        st = _status(p)
        if progress and st["enabled"] and looking != p.get_name_owner():
            looking = p.get_name_owner()
            try:
                _call(p, "Browse", GLib.Variant("(b)", (True,)))
            except GLib.Error as exc:
                print(exc.message, file=sys.stderr)
            st = _status(p)
        st["rev"] = revision(st, progress)
        left = start + timeout - time.monotonic()
        if st["rev"] != rev or left <= 0:
            return st
        timer = GLib.timeout_add(int(left * 1000) + 1, lambda: (loop.quit(), GLib.SOURCE_CONTINUE)[1])
        loop.run()  # signals that came during the calls above are still queued, and end it at once
        GLib.source_remove(timer)
        # Signals come in groups; and each answer costs the popup a new process
        pause = 0.15
        if progress and any(t.get("state") in ("sending", "receiving") for t in st["transfers"]):
            pause = max(pause, start + interval - time.monotonic())
        time.sleep(pause)


def _status(p: Gio.DBusProxy | None = None) -> dict:
    try:
        p = p or _proxy()
    except GLib.Error as exc:
        return {"available": False, "enabled": False, "status": "unavailable", "detail": exc.message,
                "peers": [], "offers": [], "transfers": []}
    if p.get_name_owner() is None:
        return {"available": False, "enabled": False, "status": "unavailable",
                "detail": no_service(), "peers": [], "offers": [], "transfers": []}
    try:
        st = (_call(p, "GetState") or [{}])[0]
        peers = (_call(p, "GetPeers") or [[]])[0] if st.get("enabled") else []
        offers = (_call(p, "GetOffers") or [[]])[0] if st.get("enabled") else []
        transfers = (_call(p, "GetTransfers") or [[]])[0] if st.get("enabled") else []
        # Strip icon blobs from offers to keep JSON tiny and fast.
        clean_offers = []
        for o in offers:
            co = dict(o)
            co.pop("icon", None)
            clean_offers.append(co)
        st["peers"] = peers
        st["offers"] = clean_offers
        st["transfers"] = transfers[-8:]
        return st
    except GLib.Error as exc:
        return {"available": False, "enabled": False, "status": "error", "detail": exc.message,
                "peers": [], "offers": [], "transfers": []}


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = args[0] if args else "status"
    if cmd == "status":
        print(json.dumps(cmd_status(), ensure_ascii=False))
        return 0
    if cmd == "wait" and len(args) >= 2:
        try:
            print(json.dumps(cmd_wait(args[1], progress="open" in args[2:]), ensure_ascii=False))
        except GLib.Error as exc:
            print(json.dumps({"error": exc.message}))
            return 1
        return 0
    if cmd == "open-app":
        subprocess.Popen(["/usr/bin/aurora-awdl-gtk"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return 0
    if cmd == "send-clipboard":
        subprocess.Popen(["/usr/bin/aurora-awdl-gtk", "--send-clipboard"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return 0
    if cmd == "send-to" and len(args) >= 2:
        subprocess.Popen(["/usr/bin/aurora-awdl-gtk", "--send-to", args[1]],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return 0
    try:
        p = _proxy()
        if cmd == "set-enabled" and len(args) >= 2:
            # polkit may ask for a password first: five seconds were not enough to type one
            _call(p, "SetEnabled", GLib.Variant("(b)", (args[1] in ("1", "true", "on"),)), PROMPT_MS)
        elif cmd == "set-mode" and len(args) >= 2:
            seconds = int(args[2]) if len(args) >= 3 else 0
            _call(p, "SetReceiveMode", GLib.Variant("(si)", (args[1], seconds)), PROMPT_MS)
        elif cmd == "answer" and len(args) >= 3:
            oid, act = args[1], args[2]
            if act == "trust":
                _call(p, "AnswerAndTrust", GLib.Variant("(sbb)", (oid, True, True)))
            else:
                _call(p, "Answer", GLib.Variant("(sb)", (oid, act == "accept")))
        elif cmd == "cancel" and len(args) >= 2:
            _call(p, "Cancel", GLib.Variant("(s)", (args[1],)))
        else:
            return 2
    except GLib.Error as exc:
        print(json.dumps({"error": exc.message}))
        return 1
    print(json.dumps(cmd_status(), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
