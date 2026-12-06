# SPDX-License-Identifier: GPL-2.0-only
"""Lightweight D-Bus JSON bridge for the KDE Plasma 6 system tray popup (aurora-awdl-applet-ctl)."""

from __future__ import annotations

import json
import os
import subprocess
import sys

from gi.repository import Gio, GLib

BUS_NAME = "org.aurora.Awdl1"
OBJECT_PATH = "/org/aurora/Awdl1"
IFACE = "org.aurora.Awdl1"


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


def _call(proxy: Gio.DBusProxy, method: str, args=None):
    out = proxy.call_sync(method, args, Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION, 5000, None)
    return _unpack(out) if out is not None else None


def cmd_status() -> dict:
    try:
        p = _proxy()
    except GLib.Error as exc:
        return {"available": False, "enabled": False, "status": "unavailable", "detail": exc.message,
                "peers": [], "offers": [], "transfers": []}
    if p.get_name_owner() is None:
        return {"available": False, "enabled": False, "status": "unavailable",
                "detail": "aurora-awdld is not running", "peers": [], "offers": [], "transfers": []}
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
            _call(p, "SetEnabled", GLib.Variant("(b)", (args[1] in ("1", "true", "on"),)))
        elif cmd == "set-mode" and len(args) >= 2:
            _call(p, "SetReceiveMode", GLib.Variant("(si)", (args[1], 0)))
        elif cmd == "browse" and len(args) >= 2:
            _call(p, "Browse", GLib.Variant("(b)", (args[1] in ("1", "true", "on"),)))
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
