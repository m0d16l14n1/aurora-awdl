# SPDX-License-Identifier: GPL-2.0-only
"""Calls to the service (org.aurora.Awdl1) for the command line and the doctor."""

from __future__ import annotations

import os

from gi.repository import Gio, GLib

BUS_NAME = "org.aurora.Awdl1"
OBJECT_PATH = "/org/aurora/Awdl1"
IFACE = "org.aurora.Awdl1"
PROMPT_MS = 120000  # polkit may ask for a password first


def unpack(val):
    if isinstance(val, GLib.Variant):
        return unpack(val.unpack())
    if isinstance(val, dict):
        return {str(k): unpack(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [unpack(v) for v in val]
    if isinstance(val, (bytes, bytearray)):
        return ""
    return val


def proxy() -> Gio.DBusProxy:
    bus = Gio.BusType.SESSION if os.environ.get("AURORA_AWDL_BUS") == "session" else Gio.BusType.SYSTEM
    return Gio.DBusProxy.new_for_bus_sync(
        bus, Gio.DBusProxyFlags.DO_NOT_AUTO_START_AT_CONSTRUCTION, None,
        BUS_NAME, OBJECT_PATH, IFACE, None,
    )


def call(service: Gio.DBusProxy, method: str, args=None, timeout_ms: int = 5000):
    out = service.call_sync(method, args, Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION, timeout_ms, None)
    return unpack(out) if out is not None else None
