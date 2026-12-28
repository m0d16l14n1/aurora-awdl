# SPDX-License-Identifier: GPL-2.0-only
"""The part of the desktop program that is not the interface: the shared clipboard and the second display.

aurora-awdl-ui starts it and speaks JSON lines with it: what to do on the standard input, what
happened on the standard output. It ends when the input is closed. docs/ui.md lists the messages.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Optional, TextIO
from urllib.parse import unquote, urlsplit

LOG = logging.getLogger("aurora-awdl-session")


def local_path(where: str) -> Path:
    """From a file:// address or a plain path."""
    parts = urlsplit(where)
    return Path(unquote(parts.path) if parts.scheme == "file" else where)


class Session:
    """`clipboard` and `display` are given in tests; `out` takes the lines."""

    def __init__(self, out: TextIO, clipboard: Optional[Callable[..., Any]] = None,
                 display: Optional[Callable[..., Any]] = None) -> None:
        self.out = out
        self._lock = threading.Lock()
        if clipboard is None:
            from .clipboard import ClipboardService as clipboard
        self._make_display = display
        self.clip = clipboard(on_copy=lambda who, what: self.say("copied", who=who, what=what),
                              on_notice=lambda text: self.say("notice", text=text),
                              on_state=self.tell_clip,
                              on_pair=lambda name, _kind, digits: self.say("pair", name=name, digits=digits),
                              on_pair_end=lambda name, why: self.say("pair_end", name=name, why=why))
        self.display: Any = None
        self._wanted = 0  # counts the switches: what a slow start brings may no longer be wanted

    def say(self, kind: str, **what: Any) -> None:
        line = json.dumps({"t": kind, **what}, ensure_ascii=True)
        with self._lock:
            try:
                self.out.write(line + "\n")
                self.out.flush()
            except (OSError, ValueError):
                pass  # the program is gone; the end of the input follows

    def tell_clip(self) -> None:
        state = self.clip.state()
        state.pop("devices", None)
        self.say("clip", connected=self.clip.connected, **state)

    def start(self) -> None:
        self.clip.start()
        self.tell_clip()

    def stop(self) -> None:
        self.set_display(False)
        self.clip.stop(wait=1.0)

    # ------------------------------------------------------------ messages

    def handle(self, msg: dict) -> None:
        do = msg.get("do")
        if do == "hint":
            self.clip.hint()
        elif do == "copy" and "text" in msg:
            self.clip.copy_text(str(msg["text"]))
        elif do == "copy":
            self.clip.copy_files([p for p in map(Path, msg.get("paths") or []) if p.is_file()])
        elif do == "clip":
            self.clip.set_on(bool(msg.get("on")))
        elif do == "pair_open":
            self.clip.open_pairing()
        elif do == "pair_close":
            self.clip.close_pairing()
        elif do == "pair_answer":
            self.clip.pair_answer(bool(msg.get("yes")))
        elif do == "unpair":
            self.clip.remove_device(str(msg.get("id")))
        elif do == "import":
            self.clip.import_identity(local_path(str(msg.get("url"))),
                                      lambda what, why: self.say("imported", what=what, why=why))
        elif do == "forget":
            self.clip.forget_identity()
        elif do == "display":
            self.set_display(bool(msg.get("on")))
        else:
            LOG.warning("unknown message: %s", do)

    def feed(self, lines: Any) -> None:
        """Until the input ends."""
        for line in lines:
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if isinstance(msg, dict):
                try:
                    self.handle(msg)
                except Exception:  # one bad request must not end the clipboard
                    LOG.exception("%s", msg.get("do"))

    # --------------------------------------------------- the second display

    def set_display(self, on: bool) -> None:
        with self._lock:
            self._wanted += 1
            wanted, old = self._wanted, self.display
            self.display = None
        if old is not None:
            threading.Thread(target=old.stop, name="awdl-display-stop", daemon=True).start()
        if on:
            self.say("display", state="starting")
            threading.Thread(target=self._start_display, args=(wanted,), name="awdl-display", daemon=True).start()
        else:
            self.say("display", state="off", error="")

    def _start_display(self, wanted: int) -> None:
        srv = None

        def ended() -> None:
            with self._lock:
                mine = srv is not None and srv is self.display
                if mine:
                    self.display = None
            if mine:
                srv.stop()
                self.say("display", state="off", error="")

        urls: list = []
        try:
            make = self._make_display
            if make is None:
                from .sidecar import DisplayServer as make
            srv = make(ifname="awdl0", source="auto", enable_input=True, require_auth=True,
                       on_end=lambda: threading.Thread(target=ended, daemon=True).start())
            urls = srv.start()
            error = "" if urls and not srv.hub.over else "no picture from the desktop"
        except Exception as exc:
            error = str(exc) or type(exc).__name__
        with self._lock:
            current = wanted == self._wanted
            if current and not error:
                self.display = srv
        if current and not error:
            self.say("display", state="on", url=urls[0], backend=srv.hub.active_backend, error="")
            if srv.hub.over:  # it ended before it was ours
                ended()
            return
        if srv is not None:
            srv.stop()
        if current:
            self.say("display", state="off", error=error)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
    # The standard output is for the messages alone, whatever a library prints
    out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)
    from gi.repository import GLib

    from .clipboard import LockWatch
    loop = GLib.MainLoop()
    session = Session(out)
    session.start()
    watch = LockWatch(session.clip.pause)
    watch.start()

    def read() -> None:
        session.feed(sys.stdin)
        GLib.idle_add(loop.quit)

    threading.Thread(target=read, name="awdl-input", daemon=True).start()
    try:
        loop.run()
    except KeyboardInterrupt:
        pass
    watch.stop()
    session.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
