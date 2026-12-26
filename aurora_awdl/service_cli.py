# SPDX-License-Identifier: GPL-2.0-only
"""The commands that go through aurora-awdld: `aurora-awdl send`, `discover`, `on` and `off`.

They need no root, and share the service's radio session, trust and list of devices with the window
and the panel. The files are opened here, as the user (see outbox.py).
"""

from __future__ import annotations

import os
from pathlib import Path
import signal
import sys
import threading
import time
from typing import Callable, Optional, Sequence

from gi.repository import Gio, GLib

from . import outbox
from .applet_ctl import PROMPT_MS, _call, _proxy, _unpack
from .awdl import Problem
from .names import RECEIVE_NAMES, time_limit

START_SECONDS = 45.0  # AWDL keeps quiet for a while when it starts
SETTLE_SECONDS = 2.0  # after the first device: the others answer a little later
LOOK_SECONDS = 20.0  # an iPhone has to be woken first, which alone can take 10 s
LIST_SETTLE_SECONDS = 5.0  # the list is complete if nobody new answers for so long
TICK = 0.1


class Service:
    """The running aurora-awdld."""

    def __init__(self) -> None:
        self.proxy = _proxy()
        self.owner = self.proxy.get_name_owner()
        self.transfers: dict[str, dict] = {}  # the last that was said about each
        self.proxy.connect("g-signal", self._on_signal)
        self.interrupted = self.listening = False
        signal.signal(signal.SIGINT, self._on_ctrl_c)

    def _on_ctrl_c(self, _signum, _frame) -> None:
        self.interrupted = True
        if not self.listening:  # raised while GLib calls us, it would not get out of there
            raise KeyboardInterrupt

    @classmethod
    def running(cls) -> Optional["Service"]:
        try:
            svc = cls()
        except GLib.Error:  # no bus
            return None
        return svc if svc.there else None

    @property
    def there(self) -> bool:
        """Still the one we began with: after a restart it knows nothing of our transfer."""
        return self.owner is not None and self.proxy.get_name_owner() == self.owner

    def _on_signal(self, _proxy, _sender, name: str, params) -> None:
        if name == "TransferChanged":
            (t,) = _unpack(params)
            self.transfers[t["id"]] = t

    def call(self, method: str, sig: str = "", *args):
        try:
            out = _call(self.proxy, method, GLib.Variant(sig, args) if sig else None, PROMPT_MS)
        except GLib.Error as exc:
            raise Problem(_said(exc)) from exc
        return out[0] if out else None

    def pause(self) -> None:
        """A moment, in which the service's signals come in. Ctrl-C works here."""
        context = GLib.MainContext.default()
        self.listening = True
        while context.pending():
            context.iteration(False)
        self.listening = False
        if not self.interrupted:
            time.sleep(TICK)
        if self.interrupted:
            raise KeyboardInterrupt

    def send_files(self, peer: str, paths: Sequence[Path]) -> str:
        ours, theirs = outbox.socket_pair()
        fds = Gio.UnixFDList()
        handle = fds.append(theirs.fileno())
        theirs.close()
        answer: list = []

        def ask() -> None:
            try:
                out, _fds = self.proxy.call_with_unix_fd_list_sync(
                    "SendFiles", GLib.Variant("(sh)", (peer, handle)),
                    Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION, GLib.MAXINT32, fds, None)
                answer.append(out.unpack()[0])
            except GLib.Error as exc:
                answer.append(Problem(_said(exc)))
        worker = threading.Thread(target=ask, name="awdl-send", daemon=True)
        worker.start()
        try:
            with ours:  # closed half-way, by Ctrl-C or a file that cannot be read: nothing is sent
                outbox.offer(ours, paths)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the service gave up; its answer says why
        except OSError as exc:
            raise Problem(f"Can’t send {exc.filename or 'a file'}: {exc.strerror or exc}") from exc
        try:
            while worker.is_alive():
                worker.join(TICK)
        except KeyboardInterrupt:  # the service has all files, and would go on without us
            worker.join()
            if isinstance(answer[0], str):
                self.call("Cancel", "(s)", answer[0])
            raise
        if isinstance(answer[0], Problem):
            raise answer[0]
        return answer[0]


def _said(exc: GLib.Error) -> str:
    Gio.DBusError.strip_remote_error(exc)
    return exc.message


def switch(svc: Service, on: bool) -> str:
    """Turn AWDL on or off; what to tell the user."""
    svc.call("SetEnabled", "(b)", on)
    if not on:
        return "AWDL is off"
    return f"AWDL is {summary(wait_until_on(svc, starting=True))}"


def summary(state: dict) -> str:
    if not state["enabled"]:
        return state["detail"] or state["status"]
    limit = time_limit(state)
    who = RECEIVE_NAMES.get(state["receive_mode"], "?") + (f" {limit}" if limit else "")
    return f"on, as “{state['name']}”. Receiving: {who}"


def wait_until_on(svc: Service, starting: bool = False) -> dict:
    """The service's state once AWDL is on. @starting: it was just asked to."""
    end = time.monotonic() + START_SECONDS
    told = False
    while True:
        state = svc.call("GetState")
        if state["enabled"]:
            return state
        if not starting and not state["wanted"]:
            raise Problem("AWDL is turned off. Turn it on: aurora-awdl on")
        if state["status"] == "error" or time.monotonic() > end:
            raise Problem(f"AWDL did not start: {state['detail'] or state['status']}")
        if not told:
            print("Starting AWDL…", file=sys.stderr)
            told = True
        svc.pause()


def describe(peer: dict) -> str:
    kind = peer["model"] or {"other": "", "computer": ""}.get(peer["kind"], peer["kind"])
    return peer["name"] + (f"  ({kind})" if kind else "")


def discover(svc: Service, seconds: Optional[float] = None) -> int:
    """Print the devices nearby, each as soon as it answers.

    For @seconds, or without: until nobody new answers any more, LOOK_SECONDS if nobody does at all.
    """
    wait_until_on(svc)
    svc.call("Browse", "(b)", True)  # until we leave the bus
    told: set[str] = set()
    end = time.monotonic() + (LOOK_SECONDS if seconds is None else seconds)
    while time.monotonic() < end:
        for p in svc.call("GetPeers"):
            if p["resolved"] and p["id"] not in told:
                told.add(p["id"])
                if seconds is None:
                    end = time.monotonic() + LIST_SETTLE_SECONDS
                print(describe(p) + ("" if p["takes_files"] else "  takes no files now"), flush=True)
        svc.pause()
    if not told:
        print("No devices found. On an iPhone, iPad or Mac nearby, open AirDrop and let everyone send.",
              file=sys.stderr)
    return 0


def matching(peers: Sequence[dict], want: str) -> list[dict]:
    """The devices @want may mean: one of exactly that name or ID, else those it is a part of."""
    want = want.casefold()
    exact = [p for p in peers if want in (p["name"].casefold(), p["id"].casefold())]
    return exact or [p for p in peers if want in f"{p['name']} {p['model']} {p['kind']}".casefold()]


def find(svc: Service, want: str, seconds: float, ask: Callable[[list[dict]], dict]) -> dict:
    """The device to send to; @ask picks one of several."""
    svc.call("Browse", "(b)", True)
    end = time.monotonic() + seconds
    settled = None
    while True:
        near = [p for p in svc.call("GetPeers") if p["resolved"]]
        fits = matching([p for p in near if p["takes_files"]], want)
        now = time.monotonic()
        if fits and settled is None:
            settled = min(now + SETTLE_SECONDS, end)
        if fits and len(fits) == 1 and want and want.casefold() == fits[0]["name"].casefold():
            return fits[0]
        if fits and now >= settled:
            return fits[0] if len(fits) == 1 else ask(fits)
        if now >= end:
            others = ", ".join(p["name"] + ("" if p["takes_files"] else " (takes no files now)") for p in near)
            raise Problem((f"No device called “{want}” nearby" if want else "No device nearby")
                          + (f". There is: {others}" if others else ""))
        svc.pause()


def ask_in_terminal(fits: list[dict]) -> dict:
    names = [describe(p) for p in fits]
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        raise Problem("More than one device: " + ", ".join(names) + ". Pick one with --to NAME")
    for i, name in enumerate(names, 1):
        print(f"{i}  {name}", file=sys.stderr)
    while True:
        print("Send to which one? ", end="", file=sys.stderr, flush=True)
        line = sys.stdin.readline()
        if not line.strip():
            raise Problem("Nothing sent")
        if line.strip().isdecimal() and 1 <= int(line) <= len(fits):
            return fits[int(line) - 1]


class Progress:
    """One line that is written over in a terminal; elsewhere only what is new."""

    def __init__(self, out=None) -> None:
        self.out = out or sys.stderr
        self.live = self.out.isatty()
        self.last = ""

    def show(self, text: str, passing: bool = False) -> None:
        """@passing: not worth a line of its own."""
        if text == self.last or (passing and not self.live):
            return
        self.last = text
        self.out.write(f"\r\x1b[K{text}" if self.live else f"{text}\n")
        self.out.flush()

    def end(self) -> None:
        if self.live and self.last:
            self.out.write("\n")


def follow(svc: Service, tid: str, name: str) -> int:
    """Tell how the transfer goes, until it has ended."""
    line = Progress()
    try:
        while True:
            t = svc.transfers.get(tid) or next((t for t in svc.call("GetTransfers") if t["id"] == tid), None)
            state = t["state"] if t else ""
            if state == "done":
                line.show(f"Sent to {name}")
                return 0
            if state in ("declined", "cancelled", "failed") or not svc.there:
                line.show({"declined": f"{name} declined", "cancelled": "Cancelled"}.get(
                    state, f"Not sent: {(t or {}).get('error') or 'the service stopped'}"))
                return 1
            if state == "waiting":
                line.show(f"Waiting for {name}…")
            elif t and t["total"]:
                line.show(f"Sending to {name}: {min(100, 100 * t['done'] // t['total'])} %", passing=True)
            svc.pause()
    except KeyboardInterrupt:
        svc.call("Cancel", "(s)", tid)
        line.show("Cancelled")
        return 130
    finally:
        line.end()


def send(svc: Service, paths: Sequence[Path], text: Optional[str], want: str, seconds: float) -> int:
    for p in paths:
        if not os.path.lexists(p):
            raise Problem(f"File not found: {p}")
    wait_until_on(svc)
    peer = find(svc, want, seconds, ask_in_terminal)
    if text is not None:
        tid = svc.call("SendText", "(sss)", peer["id"], text, "")
    else:
        tid = svc.send_files(peer["id"], paths)
    return follow(svc, tid, peer["name"])
