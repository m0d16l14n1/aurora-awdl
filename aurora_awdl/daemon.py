# SPDX-License-Identifier: GPL-2.0-only
"""aurora-awdld: the AWDL engine as a system D-Bus service (org.aurora.Awdl1).

The engine needs root (the AWDL interface, its neighbours, the driver's debugfs files, BlueZ
management), the desktop does not. So the engine runs here, as root, and the front-ends talk
to it over the system bus:

- every call that changes something, or that reads who is nearby, is checked with polkit
  (action org.aurora.awdl.use: allowed for the active local session);
- files to send arrive as file descriptors the caller opened, never as paths root would open;
- received files are unpacked into a private staging directory and then moved into the
  Downloads folder of the user who opened the receiving window, by a child process running as
  that user, so root never writes into a home directory.
"""

from __future__ import annotations

import argparse
from functools import partial
import json
import logging
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from typing import Callable, Optional

from .mover import free_name
from .outbox import Outbox, clean_part


LOG = logging.getLogger("aurora-awdld")

BUS_NAME = "org.aurora.Awdl1"
OBJECT_PATH = "/org/aurora/Awdl1"
IFACE = "org.aurora.Awdl1"
POLKIT_ACTION = "org.aurora.awdl.use"
STATE_DIR = Path("/var/lib/aurora-awdl")
BROWSE_LINGER = 4000  # ms; how long we go on looking for devices for a client that left
UNDER_WAY = ("waiting", "sending", "receiving")  # a transfer that is not over

INTROSPECTION = f"""
<node>
  <interface name="{IFACE}">
    <method name="GetState"><arg type="a{{sv}}" direction="out"/></method>
    <method name="SetEnabled"><arg name="on" type="b" direction="in"/></method>
    <method name="SetReceiving"><arg name="seconds" type="i" direction="in"/></method>
    <method name="SetReceiveMode"><arg name="mode" type="s" direction="in"/><arg name="seconds" type="i" direction="in"/></method>
    <method name="SetName"><arg name="name" type="s" direction="in"/><arg type="s" direction="out"/></method>
    <method name="Browse"><arg name="on" type="b" direction="in"/></method>
    <method name="GetPeers"><arg type="aa{{sv}}" direction="out"/></method>
    <method name="GetOffers"><arg type="aa{{sv}}" direction="out"/></method>
    <method name="Answer">
      <arg name="offer" type="s" direction="in"/><arg name="accept" type="b" direction="in"/>
      <arg type="b" direction="out"/>
    </method>
    <method name="AnswerAndTrust">
      <arg name="offer" type="s" direction="in"/><arg name="accept" type="b" direction="in"/>
      <arg name="trust" type="b" direction="in"/><arg type="b" direction="out"/>
    </method>
    <method name="GetTrusted"><arg type="aa{{sv}}" direction="out"/></method>
    <method name="TrustDevice">
      <arg name="name" type="s" direction="in"/><arg name="model" type="s" direction="in"/>
      <arg name="sender_id" type="s" direction="in"/><arg name="auto_accept" type="b" direction="in"/>
      <arg type="a{{sv}}" direction="out"/>
    </method>
    <method name="UntrustDevice"><arg name="id" type="s" direction="in"/><arg type="b" direction="out"/></method>
    <method name="GetContacts"><arg type="as" direction="out"/></method>
    <method name="SetContacts"><arg name="contacts" type="as" direction="in"/><arg type="as" direction="out"/></method>
    <method name="Send">
      <arg name="peer" type="s" direction="in"/>
      <arg name="names" type="as" direction="in"/>
      <arg name="files" type="ah" direction="in"/>
      <arg name="transfer" type="s" direction="out"/>
    </method>
    <method name="SendFiles">
      <arg name="peer" type="s" direction="in"/>
      <arg name="channel" type="h" direction="in"/>
      <arg name="transfer" type="s" direction="out"/>
    </method>
    <method name="SendText">
      <arg name="peer" type="s" direction="in"/>
      <arg name="text" type="s" direction="in"/>
      <arg name="title" type="s" direction="in"/>
      <arg name="transfer" type="s" direction="out"/>
    </method>
    <method name="Cancel"><arg name="transfer" type="s" direction="in"/><arg type="b" direction="out"/></method>
    <method name="GetTransfers"><arg type="aa{{sv}}" direction="out"/></method>
    <method name="ClearFinished"/>
    <signal name="StateChanged"><arg type="a{{sv}}"/></signal>
    <signal name="PeersChanged"><arg type="aa{{sv}}"/></signal>
    <signal name="OfferAdded"><arg type="a{{sv}}"/></signal>
    <signal name="OfferClosed"><arg name="offer" type="s"/><arg name="outcome" type="s"/></signal>
    <signal name="TransferChanged"><arg type="a{{sv}}"/></signal>
    <signal name="TrustedChanged"><arg type="aa{{sv}}"/></signal>
    <signal name="HandoffReceived"><arg type="a{{sv}}"/></signal>
    <signal name="CopyNearby"/>
  </interface>
</node>
"""


def to_variant_dict(d: dict):
    """A plain dict as a{sv}: str, bool, int, bytes, and lists of str or of dicts."""
    from gi.repository import GLib
    out = {}
    for k, v in d.items():
        if isinstance(v, bool):
            out[k] = GLib.Variant("b", v)
        elif isinstance(v, int):
            out[k] = GLib.Variant("x", v)
        elif isinstance(v, (bytes, bytearray)):
            out[k] = GLib.Variant("ay", bytes(v))
        elif isinstance(v, str):
            out[k] = GLib.Variant("s", v)
        elif isinstance(v, list) and all(isinstance(x, str) for x in v):
            out[k] = GLib.Variant("as", v)
        elif isinstance(v, list) and all(isinstance(x, dict) for x in v):
            out[k] = GLib.Variant("aa{sv}", [to_variant_dict(x) for x in v])
        elif v is None:
            continue
        else:
            out[k] = GLib.Variant("s", str(v))
    return out


def computer_name() -> str:
    """The pretty host name (hostnamectl --pretty) if set, else the host name."""
    try:
        for line in Path("/etc/machine-info").read_text().splitlines():
            if line.startswith("PRETTY_HOSTNAME="):
                name = line.split("=", 1)[1].strip().strip('"').strip("'")
                if name:
                    return name
    except OSError:
        pass
    return socket.gethostname()


BOX_NAME = re.compile(r"t\d+-[a-z0-9_]{8}")  # as Deliverer makes them


class Deliverer:
    """Moves a transfer's files from staging into the owner's Downloads/AWDL, as the owner."""

    def __init__(self, staging: Path) -> None:
        self.staging = staging
        self.owner_uid: Optional[int] = None

    def __call__(self, paths: list[Path], transfer) -> list[Path]:
        uid = self.owner_uid
        if uid is None or uid == 0:
            return paths  # no desktop owner (tests, or root): leave them in staging
        # A new name every time: a box that could not be delivered stays, also over a reboot
        box = Path(tempfile.mkdtemp(prefix=f"{transfer.id}-", dir=self.staging))
        tops: list[Path] = []
        for p in paths:
            try:
                rel = Path(p).resolve().relative_to(self.staging.resolve())
            except ValueError:
                continue
            top = self.staging / rel.parts[0]
            if top not in tops and top != box:
                tops.append(top)
        for top in tops:
            if top.exists():
                top.rename(box / top.name)
        return self.move(box)

    def left_over(self) -> list[Path]:
        """Transfers that came in whole but did not get to Downloads: the disk was full, or we were
        stopped in the middle of it."""
        if not self.owner_uid:
            return []
        boxes = [p for p in self.staging.glob("t[0-9]*-*") if BOX_NAME.fullmatch(p.name) and p.is_dir()
                 and not p.is_symlink()]
        for box in [b for b in boxes if not any(b.iterdir())]:
            box.rmdir()
            boxes.remove(box)
        return sorted(boxes, key=lambda b: b.stat().st_mtime)

    def move(self, box: Path) -> list[Path]:
        pw = pwd.getpwuid(self.owner_uid)
        for dirpath, dirnames, filenames in os.walk(box):
            for n in dirnames + filenames:
                os.lchown(os.path.join(dirpath, n), pw.pw_uid, pw.pw_gid)
        os.chown(box, pw.pw_uid, pw.pw_gid)
        res = subprocess.run(
            # mover.py imports nothing from this package; -I keeps the user's environment out
            [sys.executable, "-I", str(Path(__file__).with_name("mover.py")), str(box)],
            capture_output=True, text=True, timeout=3600, user=pw.pw_uid, group=pw.pw_gid,
            extra_groups=os.getgrouplist(pw.pw_name, pw.pw_gid),
            env={"HOME": pw.pw_dir, "USER": pw.pw_name, "PATH": "/usr/bin:/bin"},
            cwd="/",
        )
        if res.returncode != 0:
            why = (res.stderr.strip().splitlines() or [f"mover exited {res.returncode}"])[-1]
            raise RuntimeError(f"{why} (they are in {box})")
        shutil.rmtree(box, ignore_errors=True)
        return [Path(x) for x in json.loads(res.stdout or "[]")]


class Service:
    """The D-Bus object around one Engine."""

    def __init__(self, engine_kwargs: dict, polkit: bool = True, allow_uids: tuple = ()) -> None:
        from gi.repository import Gio, GLib
        from .continuity import apply_incoming_items
        from .engine import Engine
        self.Gio, self.GLib = Gio, GLib
        self.polkit = polkit
        self.allow_uids = set(allow_uids)
        STATE = engine_kwargs.pop("state_dir", STATE_DIR)
        self.state_dir = Path(STATE)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        staging = self.state_dir / "incoming"
        staging.mkdir(mode=0o711, exist_ok=True)
        os.chmod(staging, 0o711)
        self.deliver = Deliverer(staging)
        self.engine = Engine(emit=self._emit, deliver=self.deliver, staging_dir=staging,
                             cert_dir=self.state_dir / "tls",
                             trust_path=self.state_dir / "trusted.json",
                             on_items=self._on_incoming_items, **engine_kwargs)
        self._apply_items = apply_incoming_items
        self.out_dir = self.state_dir / "outgoing"
        # Copies of files being sent. Any still here are from a run that was killed.
        shutil.rmtree(self.out_dir, ignore_errors=True)
        self.out_dir.mkdir(mode=0o700, exist_ok=True)
        self.conn = None
        self.browsers: dict[str, int] = {}
        self._auth_cache: dict[str, bool] = {}
        self._auth_waiting: dict[str, list] = {}  # callers polkit is thinking about, and their calls
        self._busy = False  # a transfer is under way,
        self._awake_fd = -1  # so the computer must not fall asleep by itself while this is open
        self._custom_name: Optional[str] = None  # set by the user; None: follow the host name
        self.node = Gio.DBusNodeInfo.new_for_xml(INTROSPECTION)

    # ------------------------------------------------------------ bus plumbing

    def run(self, bus_type) -> None:
        Gio, GLib = self.Gio, self.GLib
        self.loop = GLib.MainLoop()
        Gio.bus_own_name(bus_type, BUS_NAME, Gio.BusNameOwnerFlags.NONE,
                         self._on_bus, self._on_name, lambda *_: self._lost())
        for sig in (signal.SIGINT, signal.SIGTERM):
            GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, sig, self._quit)
        self.loop.run()
        self.engine.shutdown()

    def _lost(self) -> None:
        LOG.error("Could not own %s on the bus", BUS_NAME)
        self.loop.quit()

    def _quit(self) -> bool:
        self.loop.quit()
        return False

    def _on_bus(self, conn, _name) -> None:
        self.conn = conn
        conn.register_object(OBJECT_PATH, self.node.interfaces[0], self._on_call, None, None)
        conn.signal_subscribe("org.freedesktop.DBus", "org.freedesktop.DBus", "NameOwnerChanged",
                              "/org/freedesktop/DBus", None, self.Gio.DBusSignalFlags.NONE,
                              self._on_name_owner, None)

    def _on_name(self, _conn, _name) -> None:
        """The name is ours: only now turn AWDL back on as it was left."""
        LOG.info("On the bus as %s", BUS_NAME)
        saved = self._load_state()
        if saved.get("name"):
            try:
                self._custom_name = self.engine.set_name(saved["name"])
            except ValueError:
                pass
        if saved.get("owner") is not None:
            self.deliver.owner_uid = int(saved["owner"])
        saved_mode = saved.get("receive_mode")
        if saved_mode in ("contacts", "everyone"):
            self.engine.set_receive_mode(saved_mode, 0)
        elif saved.get("discoverable"):
            self.engine.set_receive_mode("everyone", 0)
        if saved.get("enabled"):
            self.engine.set_enabled(True)
        for box in self.deliver.left_over():
            LOG.info("Received before we were stopped, saved now: %s", box.name)
            self.engine.recover(sorted(p.name for p in box.iterdir()), partial(self.deliver.move, box))

    def _on_name_owner(self, _c, _s, _p, _i, _sig, params, _u) -> None:
        name, _old, new = params.unpack()
        if not new and name.startswith(":"):
            self._auth_cache.pop(name, None)
            refs = self.browsers.pop(name, 0)
            if refs:
                # Not at once: the panel popup looks through one short process after another, and
                # starting over each time would mean new Bluetooth adverts every second
                self.GLib.timeout_add(BROWSE_LINGER, self._stop_browsing, refs)

    def _stop_browsing(self, refs: int) -> bool:
        for _ in range(refs):
            self.engine.browse(False)
        return False

    def _emit(self, kind: str, payload: dict) -> None:
        """From engine threads: hand the signal to the main loop."""
        self.GLib.idle_add(self._emit_main, kind, payload)
        if kind == "transfer":
            self.GLib.idle_add(self._keep_awake)

    def _emit_main(self, kind: str, payload: dict) -> bool:
        if self.conn is None:
            return False
        GLib = self.GLib
        if kind == "state":
            args = GLib.Variant("(a{sv})", (to_variant_dict(payload),))
            name = "StateChanged"
        elif kind == "peers":
            args = GLib.Variant("(aa{sv})", ([to_variant_dict(p) for p in payload["peers"]],))
            name = "PeersChanged"
        elif kind == "offer":
            args = GLib.Variant("(a{sv})", (to_variant_dict(payload),))
            name = "OfferAdded"
        elif kind == "offer-closed":
            args = GLib.Variant("(ss)", (payload["id"], payload["outcome"]))
            name = "OfferClosed"
        elif kind == "transfer":
            args = GLib.Variant("(a{sv})", (to_variant_dict(payload),))
            name = "TransferChanged"
        elif kind == "trusted":
            args = GLib.Variant("(aa{sv})", ([to_variant_dict(d) for d in payload["devices"]],))
            name = "TrustedChanged"
        elif kind == "handoff":
            args = GLib.Variant("(a{sv})", (to_variant_dict(payload),))
            name = "HandoffReceived"
        elif kind == "copy-nearby":
            args, name = None, "CopyNearby"
        else:
            return False
        self.conn.emit_signal(None, OBJECT_PATH, IFACE, name, args)
        return False

    def _keep_awake(self) -> bool:
        """No automatic sleep in the middle of a transfer: it ends when Wi-Fi does."""
        busy = any(t["state"] in UNDER_WAY for t in self.engine.transfers())
        if busy == self._busy or self.conn is None:
            return False
        self._busy = busy
        if not busy:
            if self._awake_fd >= 0:
                os.close(self._awake_fd)
                self._awake_fd = -1
            return False

        def done(conn, res) -> None:
            try:
                reply, fds = conn.call_with_unix_fd_list_finish(res)
                fd = fds.get(reply.get_child_value(0).get_handle())
            except self.GLib.Error as exc:  # no logind here
                LOG.debug("keeping the computer awake: %s", exc.message)
                return
            if self._busy and self._awake_fd < 0:
                self._awake_fd = fd
            else:
                os.close(fd)  # over already

        self.conn.call_with_unix_fd_list(
            "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "Inhibit",
            # "idle", not "sleep": closing the lid or choosing Sleep must still do what it says
            self.GLib.Variant("(ssss)", ("idle", "AWDL", "Files are being sent or received", "block")),
            self.GLib.VariantType.new("(h)"), self.Gio.DBusCallFlags.NONE, 10000, None, None, done)
        return False

    # ---------------------------------------------------------------- polkit

    def _caller_uid(self, sender: str) -> int:
        reply = self.conn.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus",
                                    "org.freedesktop.DBus", "GetConnectionUnixUser",
                                    self.GLib.Variant("(s)", (sender,)), None,
                                    self.Gio.DBusCallFlags.NONE, 5000, None)
        return int(reply.unpack()[0])

    def _authorized(self, sender: str, then) -> None:
        """Call `then(ok)` once the caller's right to use AWDL is known.

        polkit is asked without blocking the main loop: with an authentication agent, an
        auth_admin answer waits for a password dialog, and every other client must keep working
        meanwhile. Answers are cached per bus connection; a check that did not work out (polkit
        restarting, a timeout) is no answer and the next call asks again.
        """
        if sender in self._auth_cache:
            then(self._auth_cache[sender])
            return
        if sender in self._auth_waiting:  # a front-end starts with several calls at once
            self._auth_waiting[sender].append(then)
            return
        uid = self._caller_uid(sender)
        if uid == 0 or uid in self.allow_uids or not self.polkit:
            ok = uid == 0 or uid in self.allow_uids
            self._auth_cache[sender] = ok
            then(ok)
            return
        GLib = self.GLib
        subject = ("system-bus-name", {"name": GLib.Variant("s", sender)})
        self._auth_waiting[sender] = [then]

        def done(conn, res, _data) -> None:
            ok = False
            try:
                ok = bool(conn.call_finish(res).unpack()[0][0])
                self._auth_cache[sender] = ok
            except Exception as exc:
                LOG.warning("polkit check for %s failed: %s", sender, exc)
            for call in self._auth_waiting.pop(sender, []):
                call(ok)

        self.conn.call(
            "org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority",
            "org.freedesktop.PolicyKit1.Authority", "CheckAuthorization",
            GLib.Variant("((sa{sv})sa{ss}us)", (subject, POLKIT_ACTION, {}, 1, "")),
            GLib.VariantType.new("((bba{ss}))"), self.Gio.DBusCallFlags.NONE, 120000, None, done, None)

    # ----------------------------------------------------------------- calls

    def _on_call(self, conn, sender, _path, _iface, method, params, inv) -> None:
        if method == "GetState":
            self._dispatch(sender, method, params, inv)
            return

        def then(ok: bool) -> None:
            if ok:
                self._dispatch(sender, method, params, inv)
            else:
                inv.return_dbus_error("org.aurora.Awdl1.Error.NotAuthorized",
                                      "Not allowed to use AWDL from this session")
        try:
            self._authorized(sender, then)
        except Exception as exc:  # the caller left the bus while we asked who it is
            LOG.debug("%s from %s: %s", method, sender, exc)
            inv.return_dbus_error("org.aurora.Awdl1.Error.Failed", str(exc))

    def _dispatch(self, sender, method, params, inv) -> None:
        GLib = self.GLib
        try:
            e = self.engine
            if method == "GetState":
                inv.return_value(GLib.Variant("(a{sv})", (to_variant_dict(e.state()),)))
            elif method == "SetEnabled":
                (on,) = params.unpack()
                e.set_enabled(on)
                self._save_state()
                inv.return_value(None)
            elif method == "SetReceiving":
                (seconds,) = params.unpack()
                if seconds >= 0:
                    self.deliver.owner_uid = self._caller_uid(sender)
                e.set_receiving(int(seconds))
                self._save_state()
                inv.return_value(None)
            elif method == "SetReceiveMode":
                mode, seconds = params.unpack()
                if mode != "off":
                    self.deliver.owner_uid = self._caller_uid(sender)
                e.set_receive_mode(str(mode), int(seconds))
                self._save_state()
                inv.return_value(None)
            elif method == "Browse":
                (on,) = params.unpack()
                have = self.browsers.get(sender, 0)
                if on:
                    self.browsers[sender] = have + 1
                    e.browse(True)
                elif have:
                    self.browsers[sender] = have - 1
                    e.browse(False)
                inv.return_value(None)
            elif method == "GetPeers":
                inv.return_value(GLib.Variant("(aa{sv})", ([to_variant_dict(p) for p in e.peers()],)))
            elif method == "GetOffers":
                inv.return_value(GLib.Variant("(aa{sv})", ([to_variant_dict(o) for o in e.offers()],)))
            elif method == "Answer":
                offer, accept = params.unpack()
                if accept:
                    self.deliver.owner_uid = self._caller_uid(sender)
                    self._save_state()
                inv.return_value(GLib.Variant("(b)", (e.answer(offer, accept),)))
            elif method == "AnswerAndTrust":
                offer, accept, trust = params.unpack()
                if accept:
                    self.deliver.owner_uid = self._caller_uid(sender)
                    self._save_state()
                inv.return_value(GLib.Variant("(b)", (e.answer(offer, accept, trust=trust),)))
            elif method == "GetTrusted":
                inv.return_value(GLib.Variant("(aa{sv})", ([to_variant_dict(d) for d in e.trusted_devices()],)))
            elif method == "TrustDevice":
                dname, dmodel, sid, auto = params.unpack()
                dev = e.trust_device(dname, dmodel, sid, auto_accept=bool(auto))
                inv.return_value(GLib.Variant("(a{sv})", (to_variant_dict(dev),)))
            elif method == "UntrustDevice":
                (did,) = params.unpack()
                inv.return_value(GLib.Variant("(b)", (e.untrust_device(did),)))
            elif method == "GetContacts":
                inv.return_value(GLib.Variant("(as)", (e.contacts(),)))
            elif method == "SetContacts":
                (contacts,) = params.unpack()
                inv.return_value(GLib.Variant("(as)", (e.set_contacts(contacts),)))
            elif method == "Send":
                self._send(params, inv)
            elif method == "SendFiles":
                self._send_files(params, inv)
            elif method == "SendText":
                peer_id, text, title = params.unpack()
                tid = e.send_text(peer_id, text, title=title or "Clipboard")
                inv.return_value(GLib.Variant("(s)", (tid,)))
            elif method == "Cancel":
                (tid,) = params.unpack()
                inv.return_value(GLib.Variant("(b)", (e.cancel(tid),)))
            elif method == "GetTransfers":
                inv.return_value(GLib.Variant("(aa{sv})", ([to_variant_dict(t) for t in e.transfers()],)))
            elif method == "ClearFinished":
                e.clear_finished()
                inv.return_value(None)
            elif method == "SetName":
                (name,) = params.unpack()
                try:
                    clean = e.set_name(name)
                    self._custom_name = clean
                except ValueError as exc:
                    inv.return_dbus_error("org.aurora.Awdl1.Error.InvalidName", str(exc))
                    return
                self._save_state()
                inv.return_value(GLib.Variant("(s)", (clean,)))
            else:
                inv.return_dbus_error("org.freedesktop.DBus.Error.UnknownMethod", method)
        except Exception as exc:
            LOG.warning("%s failed: %s", method, exc)
            inv.return_dbus_error("org.aurora.Awdl1.Error.Failed", str(exc))

    def _send(self, params, inv) -> None:
        """A few files, their descriptors in the call itself (SendFiles has no such limit)."""
        peer = params.get_child_value(0).get_string()
        names = params.get_child_value(1).unpack()
        handles = params.get_child_value(2).unpack()
        fdlist = inv.get_message().get_unix_fd_list()
        if fdlist is None or len(handles) != len(names) or not names:
            raise ValueError("one open file per name is needed")
        fds: list[int] = []
        try:
            for h in handles:
                fds.append(fdlist.get(h))
        except Exception:
            for fd in fds:
                os.close(fd)
            raise

        def fill(box: Outbox) -> None:
            try:
                for name in names:
                    box.add_file(free_name(box.dir, clean_part(name)).name, fds.pop(0))
            finally:
                while fds:  # the ones add_file() did not get to
                    os.close(fds.pop())
        self._stage_and_send(peer, fill, inv)

    def _send_files(self, params, inv) -> None:
        """Any number of files and folders, over a socket pair (see outbox.py)."""
        peer = params.get_child_value(0).get_string()
        fdlist = inv.get_message().get_unix_fd_list()
        if fdlist is None:
            raise ValueError("no channel")
        channel = socket.socket(fileno=fdlist.get(params.get_child_value(1).get_handle()))

        def fill(box: Outbox) -> None:
            with channel:
                box.fill(channel)
        self._stage_and_send(peer, fill, inv)

    def _stage_and_send(self, peer: str, fill: Callable[[Outbox], None], inv) -> None:
        """Answers the call with the transfer's ID once the files are here; off the main loop."""
        def answer(func, *args) -> None:
            self.GLib.idle_add(lambda: (func(*args), False)[1])

        def run() -> None:
            box = None
            try:
                box = Outbox(self.out_dir)
                fill(box)
                tid = self.engine.send(peer, box.paths, on_finished=lambda _t: box.close())
            except Exception as exc:
                if box is not None:
                    box.close()
                LOG.warning("Taking the files to send failed: %s", exc)
                answer(inv.return_dbus_error, "org.aurora.Awdl1.Error.Failed",
                       getattr(exc, "strerror", None) or str(exc))
                return
            answer(inv.return_value, self.GLib.Variant("(s)", (tid,)))

        threading.Thread(target=run, name="awdl-stage", daemon=True).start()

    def _on_incoming_items(self, items: list[dict], sender: str) -> None:
        """Handle URL/text handoff items arriving via AWDL /Ask."""
        self._apply_items(items, sender=sender, auto_open=False)

    # ----------------------------------------------------------- persistence

    def _load_state(self) -> dict:
        """What the switches were left at: AWDL on, who may send, and whose Downloads get files."""
        try:
            saved = json.loads((self.state_dir / "state.json").read_text())
            return saved if isinstance(saved, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_state(self) -> None:
        st = self.engine.state()
        try:
            tmp = self.state_dir / "state.json.tmp"
            tmp.write_text(json.dumps({
                "enabled": st["wanted"],  # not "off" because it did not work at the moment
                "receive_mode": st["lasting_mode"],  # not "everyone" because of a time limit
                "owner": self.deliver.owner_uid,
                "name": self._custom_name,
            }))
            tmp.replace(self.state_dir / "state.json")
        except OSError as exc:
            LOG.debug("saving state: %s", exc)


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="aurora-awdld", description="AWDL file sharing as a D-Bus service")
    p.add_argument("-i", "--interface", default="awdl0")
    p.add_argument("--session-bus", action="store_true", help="Own the name on the session bus (tests)")
    p.add_argument("--no-polkit", action="store_true", help="Do not ask polkit (only root and --allow-user callers)")
    p.add_argument("--allow-user", action="append", default=[], metavar="USER",
                   help="Let this user use AWDL without asking polkit (systems without polkit)")
    p.add_argument("--no-ble", action="store_true", help="No Bluetooth wake advert or listener")
    p.add_argument("--no-quic", action="store_true", help="Disable HTTP/3 (QUIC) receiver/sender")
    p.add_argument("--quic-port", type=int, default=0,
                   help="UDP port for HTTP/3 (default: the number of --port, any other if it is taken)")
    p.add_argument("--quiet-start", type=float, default=20.0)
    p.add_argument("--port", type=int, default=8770)
    p.add_argument("--name", default=None, help="Computer name shown to others (default: the pretty host name)")
    p.add_argument("--model", default="MacBookAir")
    p.add_argument("--state-dir", default=str(STATE_DIR))
    p.add_argument("--no-neighbors", action="store_true", help="No permanent IPv6 neighbour entries (veth tests)")
    p.add_argument("-v", "--verbose", action="store_true")
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    from gi.repository import Gio
    svc = Service({
        "ifname": a.interface, "computer_name": a.name or computer_name(), "model": a.model,
        "port": a.port, "ble": not a.no_ble, "quic": not a.no_quic, "quic_port": a.quic_port,
        "quiet_start": a.quiet_start, "state_dir": a.state_dir,
        "neighbors": not a.no_neighbors,
    }, polkit=not a.no_polkit, allow_uids=tuple(pwd.getpwnam(u).pw_uid for u in a.allow_user))
    svc.run(Gio.BusType.SESSION if a.session_bus else Gio.BusType.SYSTEM)
    return 0


if __name__ == "__main__":
    sys.exit(main())
