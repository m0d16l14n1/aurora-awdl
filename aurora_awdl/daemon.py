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
import fcntl
import json
import logging
import os
from pathlib import Path
import pwd
import shutil
import signal
import socket
import subprocess
import sys
import threading
from typing import Optional

_FICLONE = 0x40049409  # Linux FS_IOC_FICLONE (instant zero-space CoW clone on btrfs/xfs)

LOG = logging.getLogger("aurora-awdld")

BUS_NAME = "org.aurora.Awdl1"
OBJECT_PATH = "/org/aurora/Awdl1"
IFACE = "org.aurora.Awdl1"
POLKIT_ACTION = "org.aurora.awdl.use"
STATE_DIR = Path("/var/lib/aurora-awdl")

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


def safe_name(name: str) -> str:
    """A file name from a caller: its last component, never empty, '.' or '..'."""
    base = os.path.basename(name.replace("\x00", "")).strip()
    return base if base not in ("", ".", "..") else "file"


class Deliverer:
    """Moves a transfer's files from staging into the owner's Downloads/AWDL, as the owner."""

    def __init__(self, staging: Path) -> None:
        self.staging = staging
        self.owner_uid: Optional[int] = None

    def __call__(self, paths: list[Path], transfer) -> list[Path]:
        uid = self.owner_uid
        if uid is None or uid == 0:
            return paths  # no desktop owner (tests, or root): leave them in staging
        pw = pwd.getpwuid(uid)
        box = self.staging / f"{transfer.id}-{os.getpid()}"
        box.mkdir(mode=0o700)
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
        for dirpath, dirnames, filenames in os.walk(box):
            for n in dirnames + filenames:
                os.lchown(os.path.join(dirpath, n), pw.pw_uid, pw.pw_gid)
        os.chown(box, pw.pw_uid, pw.pw_gid)
        res = subprocess.run(
            # mover.py imports nothing from this package; -I keeps the user's environment out
            [sys.executable, "-I", str(Path(__file__).with_name("mover.py")), str(box)],
            capture_output=True, text=True, timeout=600, user=pw.pw_uid, group=pw.pw_gid,
            extra_groups=os.getgrouplist(pw.pw_name, pw.pw_gid),
            env={"HOME": pw.pw_dir, "USER": pw.pw_name, "PATH": "/usr/bin:/bin"},
            cwd="/",
        )
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or f"mover exited {res.returncode}")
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
        self.out_dir.mkdir(mode=0o700, exist_ok=True)
        self.conn = None
        self.browsers: dict[str, int] = {}
        self._auth_cache: dict[str, bool] = {}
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

    def _on_name_owner(self, _c, _s, _p, _i, _sig, params, _u) -> None:
        name, _old, new = params.unpack()
        if not new and name.startswith(":"):
            self._auth_cache.pop(name, None)
            refs = self.browsers.pop(name, 0)
            for _ in range(refs):
                self.engine.browse(False)

    def _emit(self, kind: str, payload: dict) -> None:
        """From engine threads: hand the signal to the main loop."""
        self.GLib.idle_add(self._emit_main, kind, payload)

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
        else:
            return False
        self.conn.emit_signal(None, OBJECT_PATH, IFACE, name, args)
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
        meanwhile. Answers are cached per bus connection.
        """
        if sender in self._auth_cache:
            then(self._auth_cache[sender])
            return
        uid = self._caller_uid(sender)
        if uid == 0 or uid in self.allow_uids or not self.polkit:
            ok = uid == 0 or uid in self.allow_uids
            self._auth_cache[sender] = ok
            then(ok)
            return
        GLib = self.GLib
        subject = ("system-bus-name", {"name": GLib.Variant("s", sender)})

        def done(conn, res, _data) -> None:
            try:
                ok = bool(conn.call_finish(res).unpack()[0][0])
            except Exception as exc:
                LOG.warning("polkit check for %s failed: %s", sender, exc)
                ok = False
            self._auth_cache[sender] = ok
            then(ok)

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
        self._authorized(sender, then)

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
                self._send(sender, params, inv)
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

    def _send(self, sender, params, inv) -> None:
        """Stage the caller's open file descriptors (reflink if possible, else async copy) and send."""
        peer = params.get_child_value(0).get_string()
        names = params.get_child_value(1).unpack()
        handles = params.get_child_value(2).unpack()
        fdlist = inv.get_message().get_unix_fd_list()
        if fdlist is None or len(handles) != len(names) or not names:
            raise ValueError("one open file per name is needed")
        # Extract and own the FDs synchronously before returning from the D-Bus handler.
        staged_fds: list[tuple[str, int]] = []
        try:
            for name, h in zip(names, handles):
                staged_fds.append((safe_name(name), fdlist.get(h)))
        except Exception:
            for _, fd in staged_fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise

        def _stage_and_send() -> None:
            box = Path(self._mkdtemp())
            paths: list[Path] = []
            try:
                for base_name, fd in staged_fds:
                    dest = box / base_name
                    n = 1
                    while dest.exists():
                        dest = box / f"{Path(base_name).stem} ({n}){Path(base_name).suffix}"
                        n += 1
                    with os.fdopen(fd, "rb") as src, open(dest, "xb") as out:
                        cloned = False
                        try:
                            fcntl.ioctl(out.fileno(), _FICLONE, src.fileno())
                            cloned = True
                        except OSError:
                            pass
                        if not cloned:
                            shutil.copyfileobj(src, out, 1 << 20)
                    paths.append(dest)
                tid = self.engine.send(
                    peer, paths, on_finished=lambda _t: shutil.rmtree(box, ignore_errors=True),
                )
            except Exception as exc:
                for _, fd in staged_fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                shutil.rmtree(box, ignore_errors=True)
                LOG.warning("Send staging failed: %s", exc)
                self.GLib.idle_add(
                    lambda msg=str(exc): (
                        inv.return_dbus_error("org.aurora.Awdl1.Error.Failed", msg), False
                    )[1]
                )
                return
            self.GLib.idle_add(
                lambda t=tid: (inv.return_value(self.GLib.Variant("(s)", (t,))), False)[1]
            )

        threading.Thread(target=_stage_and_send, name="awdl-stage", daemon=True).start()

    def _on_incoming_items(self, items: list[dict], sender: str) -> None:
        """Handle URL/text handoff items arriving via AWDL /Ask."""
        self._apply_items(items, sender=sender, auto_open=False)

    def _mkdtemp(self) -> str:
        import tempfile
        return tempfile.mkdtemp(dir=self.out_dir)

    # ----------------------------------------------------------- persistence

    def _load_state(self) -> dict:
        """What the switches were left at: AWDL on, discoverable, and whose Downloads get files."""
        try:
            saved = json.loads((self.state_dir / "state.json").read_text())
            return saved if isinstance(saved, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_state(self) -> None:
        st = self.engine.state()
        want_on = st["enabled"] or st["status"] == "starting"
        try:
            tmp = self.state_dir / "state.json.tmp"
            tmp.write_text(json.dumps({
                "enabled": bool(want_on),
                "discoverable": bool(st["discoverable"]),
                "receive_mode": st.get("receive_mode", "everyone" if st["discoverable"] else "off"),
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
    p.add_argument("--quic-port", type=int, default=0, help="UDP port for HTTP/3 (default: ephemeral)")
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
