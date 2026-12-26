# SPDX-License-Identifier: GPL-2.0-only
"""`aurora-awdl doctor`: looks at everything AWDL needs and says what to do about what is missing.

It changes nothing, sends nothing and needs no root; as root it can also look into the firewall.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
import textwrap
from typing import Callable, Iterator, Optional

from .awdl import link_state, why_no_interface

OK, WARN, BAD = "ok", "warn", "bad"
MARKS = {OK: "✓", WARN: "!", BAD: "✗"}
PORT = 8770  # TCP for HTTPS, UDP for HTTP/3
UDEV_RULE = "80-centauri-awdl.rules"


@dataclass
class Finding:
    state: str
    what: str
    hint: str = ""  # what to do about it


def _run(*cmd: str) -> tuple[int, str]:
    """(exit code, what it said); 127 where the command is missing or hangs."""
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return 127, ""
    return res.returncode, res.stdout + res.stderr


def _read(path: Path) -> Optional[str]:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return None


def interface(ifname: str, root: Path = Path("/")) -> Iterator[Finding]:
    index, up, carrier = link_state(ifname)
    if not index:
        why, hint = why_no_interface(ifname, root)
        yield Finding(BAD, why, hint)
        return
    yield Finding(OK, f"The interface {ifname} is there ({'up' if up else 'down'})")
    if up and not carrier:
        yield Finding(BAD, f"{ifname} is up, but the Wi-Fi driver did not start AWDL on it",
                      "Turn AWDL off and on. If that does not help: sudo dmesg | grep -i awdl")
    udev = _read(root / f"run/udev/data/n{index}") or ""
    if (root / "run/NetworkManager").exists() and "NM_UNMANAGED=1" not in udev:
        yield Finding(WARN, f"NetworkManager may take {ifname} for a network of its own",
                      f"The rule /etc/udev/rules.d/{UDEV_RULE} keeps it away: run install.sh again, then restart")


def service(state: Optional[dict], allowed: Optional[bool], ifname: str = "awdl0") -> Iterator[Finding]:
    """@state is what the service answered, None if it did not; @allowed whether it takes orders from us."""
    if state is None:
        if _run("systemctl", "cat", "aurora-awdld.service")[0] != 0:
            yield Finding(BAD, "The AWDL service is not installed", "sudo ./install.sh from a checkout, see the README")
        elif _run("systemctl", "is-enabled", "aurora-awdld.service")[0] != 0:
            yield Finding(BAD, "The AWDL service is not enabled", "sudo systemctl enable --now aurora-awdld.service")
        elif link_state(ifname)[0]:
            yield Finding(BAD, "The AWDL service is not running", "journalctl -b -u aurora-awdld.service")
        else:
            yield Finding(OK, f"The AWDL service is installed, and starts once {ifname} is there")
        return
    status, detail = state.get("status"), state.get("detail") or ""
    if state.get("enabled"):
        yield Finding(OK, f"AWDL is on, as “{state.get('name')}”")
        if not state.get("receiving"):
            yield Finding(WARN, "Receiving is off: others do not see this computer",
                          "Choose “Everyone for 10 Minutes” in the AWDL window or the panel menu")
    elif status == "error":
        yield Finding(BAD, detail or "AWDL did not start", "journalctl -b -u aurora-awdld.service")
    elif status in ("starting", "unavailable"):
        yield Finding(WARN, detail or "AWDL is starting")
    else:
        yield Finding(WARN, "AWDL is turned off", "Turn it on in the AWDL window or the panel menu")
    if allowed is False:
        yield Finding(BAD, "This session may not use the service",
                      "Only the person at the screen may. Over SSH, use sudo")


def bluetooth(powered: Optional[bool], root: Path = Path("/")) -> Iterator[Finding]:
    """Bluetooth wakes devices nearby and hears when they look for us."""
    missing = [t for t in ("btmgmt", "btmon") if not shutil.which(t)]
    if not list((root / "sys/class/bluetooth").glob("hci*")):
        yield Finding(BAD, "No Bluetooth adapter: devices nearby are not woken and may not show up",
                      "sudo dmesg | grep -i bluetooth")
    elif powered is False:
        yield Finding(BAD, "Bluetooth is off: devices nearby are not woken and may not show up",
                      "bluetoothctl power on")
    elif not missing:
        yield Finding(OK, "Bluetooth is " + ("on" if powered else "there"))
    if missing:
        yield Finding(BAD, f"{' and '.join(missing)} not found",
                      "Install the BlueZ tools (Arch: bluez-utils, else: bluez)")


def programs() -> Iterator[Finding]:
    from .quic import quic_available
    missing = [t for t in ("ip", "openssl") if not shutil.which(t)]
    if missing:
        yield Finding(BAD, f"{' and '.join(missing)} not found", "Install iproute2 and openssl")
    if quic_available():
        yield Finding(OK, "HTTP/3 is there, for faster transfers")
    else:
        yield Finding(WARN, "No HTTP/3: files go over HTTPS, which is slower on a busy channel",
                      "Install python-aioquic")


def firewall(firewalld: bool, root: Path = Path("/"), run: Callable[..., tuple[int, str]] = _run) -> Iterator[Finding]:
    """Others connect to us, also when we send nothing: a firewall has to let them in."""
    ufw = "ENABLED=yes" in (_read(root / "etc/ufw/ufw.conf") or "").replace(" ", "")
    if ufw:
        hint = (f"sudo ufw allow in on awdl0 to any port {PORT}\n"
                "sudo ufw allow in on awdl0 to any port 5353 proto udp")
        rules = _read(root / "etc/ufw/user6.rules")
        if rules is None:
            yield Finding(WARN, "The firewall ufw is on, and only root sees its rules",
                          f"If nothing arrives here:\n{hint}")
        elif "awdl0" in rules or f"--dport {PORT}" in rules:
            yield Finding(OK, "The firewall ufw lets AWDL in")
        else:
            yield Finding(BAD, "The firewall ufw keeps others out: nothing can arrive", hint)
    if firewalld:
        code = [run("firewall-cmd", f"--query-port={PORT}/{proto}")[0] for proto in ("tcp", "udp")]
        hint = (f"sudo firewall-cmd --permanent --add-port={PORT}/tcp --add-port={PORT}/udp --add-service=mdns\n"
                "sudo firewall-cmd --reload")
        if code == [0, 0]:
            yield Finding(OK, "The firewall firewalld lets AWDL in")
        elif 1 in code:
            yield Finding(BAD, "The firewall firewalld keeps others out: nothing can arrive", hint)
        else:
            yield Finding(WARN, "The firewall firewalld is on, and does not tell us its rules",
                          f"If nothing arrives here:\n{hint}")
    if ufw or firewalld:
        return
    if os.geteuid() == 0:
        rules = run("nft", "list", "ruleset")[1]
        drops = any("hook input" in line and "policy drop" in line for line in rules.splitlines())
        if drops and "awdl0" not in rules and str(PORT) not in rules:
            yield Finding(WARN, "A firewall drops what comes in, and has no rule for AWDL",
                          f"Let in TCP and UDP {PORT} and UDP 5353 on awdl0")
            return
    yield Finding(OK, "No firewall (ufw, firewalld) is on")


def _ask_the_bus() -> dict:
    """What only the system bus knows: the service's state, Bluetooth's power, whether firewalld runs."""
    out: dict = {"state": None, "allowed": None, "powered": None, "firewalld": False}
    try:
        from gi.repository import Gio, GLib
        from .applet_ctl import BUS_NAME, IFACE, OBJECT_PATH, _unpack
        bus = Gio.bus_get_sync(Gio.BusType.SESSION if os.environ.get("AURORA_AWDL_BUS") == "session"
                               else Gio.BusType.SYSTEM, None)
    except Exception:  # no PyGObject, no bus: then nobody can answer
        return out

    def ask(name: str, path: str, iface: str, method: str, args=None):
        return bus.call_sync(name, path, iface, method, args, None, Gio.DBusCallFlags.NO_AUTO_START, 5000,
                             None).unpack()
    dbus = ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus")
    try:
        out["state"] = _unpack(ask(BUS_NAME, OBJECT_PATH, IFACE, "GetState")[0])
        try:
            ask(BUS_NAME, OBJECT_PATH, IFACE, "GetPeers")
            out["allowed"] = True
        except GLib.Error as exc:
            out["allowed"] = False if "NotAuthorized" in exc.message else None
    except GLib.Error:
        pass
    try:
        things = ask("org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects")[0]
        on = [bool(ifaces["org.bluez.Adapter1"].get("Powered")) for ifaces in things.values()
              if "org.bluez.Adapter1" in ifaces]
        out["powered"] = any(on) if on else None
    except GLib.Error:
        pass
    try:
        out["firewalld"] = bool(ask(*dbus, "NameHasOwner", GLib.Variant("(s)", ("org.fedoraproject.FirewallD1",)))[0])
    except GLib.Error:
        pass
    return out


def examine(ifname: str = "awdl0") -> list[Finding]:
    told = _ask_the_bus()
    return [*interface(ifname), *service(told["state"], told["allowed"], ifname), *bluetooth(told["powered"]),
            *programs(), *firewall(told["firewalld"])]


def report(findings: list[Finding]) -> str:
    lines = []
    for f in findings:
        lines.append(f"{MARKS[f.state]} {f.what}")
        if f.hint and f.state != OK:
            lines.append(textwrap.indent(f.hint, "    "))
    bad = sum(f.state == BAD for f in findings)
    what = f"{bad} thing{'s' if bad > 1 else ''}" if bad else "Nothing is"
    return "\n".join([*lines, "", f"{what} in the way of AWDL."])
