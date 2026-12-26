# SPDX-License-Identifier: GPL-2.0-only
"""AWDL file sharing for the desktop (shown as "AWDL"): a GTK 4 / libadwaita front-end for aurora-awdld.

One window for Plasma, GNOME and Hyprland alike:

- a switch that turns AWDL (the awdl0 interface) on and off;
- who may send to this computer: nobody, known devices, or everyone, for ten minutes or until it
  is changed (the service remembers it across restarts and AWDL off/on);
- the devices nearby as tiles: click one to pick files, or drop files on it; each tile shows
  Waiting / Sending n % / Sent / Declined;
- incoming requests as an Accept / Decline dialog with the sender's preview, and as a
  notification with the same two buttons while the window is hidden;
- recent transfers, with Open and Show in Folder for what arrived.

`aurora-awdl-gtk --send FILE...` opens it to pick a device for those files (the file
managers' "Send with AWDL" entry). `--background` keeps it running without a window, for
the notifications (the autostart entry).

All the work is in the service; this talks to org.aurora.Awdl1 on the system bus
(AURORA_AWDL_BUS=session for tests).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Optional
from urllib.parse import unquote, urlparse

import math

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
gi.require_version("Gsk", "4.0")
from gi.repository import Adw, Gdk, Gio, GLib, Graphene, Gsk, Gtk, Pango  # noqa: E402

from . import outbox  # noqa: E402
from .awdl import no_service  # noqa: E402
from .clipboard import ClipboardService, LockWatch  # noqa: E402
from .names import RECEIVE_NAMES, time_limit  # noqa: E402

APP_ID = "org.aurora.Awdl"
BUS_NAME = "org.aurora.Awdl1"
OBJECT_PATH = "/org/aurora/Awdl1"
IFACE = "org.aurora.Awdl1"

def esc(text: str) -> str:
    """For Adwaita titles, subtitles, banners, toasts and descriptions, which are Pango markup:
    a name or file name with "<" or "&" would otherwise blank the text or show the wrong one."""
    return GLib.markup_escape_text(text)


def body_text(text: str) -> str:
    """For notification bodies: most desktops read tags in them, GNOME shows them as they are, so
    escaping would be wrong on one of the two. Without a "<" there is no tag."""
    return text.replace("<", "‹").replace(">", "›")


KIND_ICONS = {
    "phone": ["phone-symbolic", "smartphone-symbolic", "phone"],
    "tablet": ["tablet-symbolic", "computer-apple-ipad-symbolic", "tablet"],
    "laptop": ["computer-laptop-symbolic", "laptop-symbolic", "computer-symbolic"],
    "desktop": ["computer-symbolic", "video-display-symbolic"],
    "computer": ["computer-symbolic"],
    "other": ["network-wireless-symbolic"],
}

IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tif", ".tiff")
MAX_CLIP_IMAGE = 64 * 1000 * 1000  # bytes of an image file that is still decoded for the clipboard

CSS = b"""
.awdl-tile { padding: 10px 6px; border-radius: 14px; }
.awdl-tile:hover { background: alpha(currentColor, 0.07); }
.awdl-tile.drop-hover { background: alpha(@accent_bg_color, 0.25); }
.awdl-avatar { border-radius: 999px; min-width: 64px; min-height: 64px;
                  background: alpha(@accent_bg_color, 0.15); color: @accent_color; }
.awdl-avatar.busy { background: alpha(@accent_bg_color, 0.35); }
.awdl-tile-state { font-size: smaller; }
.awdl-radar { color: @accent_color; }
.awdl-ring { color: @accent_color; }
"""


def v_unpack(v) -> dict:
    return {k: (x.unpack() if hasattr(x, "unpack") else x) for k, x in v.items()} if v else {}


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000.0
    return f"{n} B"


ACTIVE = ("waiting", "sending", "receiving")


class RateMeter:
    """Speed and time left of one transfer, from the byte counts the service reports."""

    WINDOW = 5.0  # seconds: AWDL delivers in bursts, a shorter window jumps around

    def __init__(self) -> None:
        self._points: list[tuple[float, int]] = []

    def add(self, done: int, now: Optional[float] = None) -> None:
        now = time.monotonic() if now is None else now
        if self._points and done < self._points[-1][1]:
            self._points.clear()  # the sender started over
        self._points.append((now, done))
        while len(self._points) > 2 and now - self._points[1][0] >= self.WINDOW:
            self._points.pop(0)

    def rate(self) -> float:
        """Bytes per second; 0 until there is a second's worth to go by."""
        if len(self._points) < 2:
            return 0.0
        (t0, b0), (t1, b1) = self._points[0], self._points[-1]
        return (b1 - b0) / (t1 - t0) if t1 - t0 >= 1.0 else 0.0

    def text(self, total: int) -> str:
        """"12.3 MB/s · 40 s left", or "" while the speed is not known."""
        rate = self.rate()
        if rate < 1:
            return ""
        out = f"{human_size(int(rate))}/s"
        left = (total - self._points[-1][1]) / rate if total else 0.0
        if left >= 90:
            out += f" · {round(left / 60)} min left"
        elif left >= 1:
            out += f" · {round(left)} s left"
        return out


def error_text(err) -> str:
    """The message of a D-Bus error, without the "GDBus.Error:<name>: " in front of it."""
    msg = getattr(err, "message", "") or ""
    if msg.startswith("GDBus.Error:"):
        msg = msg.partition(": ")[2]
    return msg or "Something went wrong"


def describe_files(files: list) -> str:
    """'a photo', '3 photos', 'report.pdf', '2 items' ..."""
    if not files:
        return "nothing"
    images = sum(1 for f in files if str(f.get("type", "")).startswith(("public.jpeg", "public.png", "public.heic", "public.image")))
    if images == len(files):
        return "a photo" if images == 1 else f"{images} photos"
    if len(files) == 1:
        return str(files[0].get("name") or "a file")
    return f"{len(files)} items"


class Backend:
    """The service, over D-Bus."""

    def __init__(self, on_signal) -> None:
        bus = Gio.BusType.SESSION if os.environ.get("AURORA_AWDL_BUS") == "session" else Gio.BusType.SYSTEM
        self.proxy = Gio.DBusProxy.new_for_bus_sync(
            bus, Gio.DBusProxyFlags.DO_NOT_AUTO_START_AT_CONSTRUCTION, None,
            BUS_NAME, OBJECT_PATH, IFACE, None)
        self.proxy.connect("g-signal", lambda _p, _s, name, params: on_signal(name, params))

    @property
    def present(self) -> bool:
        return self.proxy.get_name_owner() is not None

    def call(self, method: str, args=None, done=None, fdlist=None) -> None:
        def _cb(proxy, res):
            try:
                if fdlist is not None:
                    out, _ = proxy.call_with_unix_fd_list_finish(res)
                else:
                    out = proxy.call_finish(res)
                if done:
                    done(out.unpack() if out is not None else None, None)
            except GLib.Error as err:
                if done:
                    done(None, err)
                else:
                    print(f"aurora-awdl: {method}: {err.message}", file=sys.stderr)
        if fdlist is not None:
            self.proxy.call_with_unix_fd_list(method, args, Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION,
                                              600000, fdlist, None, _cb)
        else:
            self.proxy.call(method, args, Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION, 120000, None, _cb)

    def call_sync(self, method: str, args=None):
        out = self.proxy.call_sync(method, args, Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION, 10000, None)
        return out.unpack() if out is not None else None


class ProgressRing(Gtk.Widget):
    """Concentric progress ring(s) around the avatar (outer blue = sending, inner green = receiving)."""

    WIDTH = 3.0

    def __init__(self) -> None:
        super().__init__(visible=False, can_target=False)
        self.add_css_class("awdl-ring")
        self.send_active = False
        self.send_fraction = 0.0
        self.recv_active = False
        self.recv_fraction = 0.0

    def set_progress(
        self,
        *,
        send_active: bool = False,
        send_fraction: float = 0.0,
        recv_active: bool = False,
        recv_fraction: float = 0.0,
    ) -> None:
        sf = min(max(send_fraction, 0.0), 1.0)
        rf = min(max(recv_fraction, 0.0), 1.0)
        changed = (
            send_active != self.send_active
            or recv_active != self.recv_active
            or sf != self.send_fraction
            or rf != self.recv_fraction
        )
        self.send_active = send_active
        self.send_fraction = sf
        self.recv_active = recv_active
        self.recv_fraction = rf
        self.set_visible(send_active or recv_active)
        if changed:
            self.queue_draw()

    @staticmethod
    def _draw_ring(snapshot, cx: float, cy: float, r: float, width: float, fraction: float, color: Gdk.RGBA) -> None:
        if r <= 2.0:
            return
        track = color.copy()
        track.alpha *= 0.22
        stroke = Gsk.Stroke.new(width)
        stroke.set_line_cap(Gsk.LineCap.ROUND)
        circle = Gsk.PathBuilder.new()
        circle.add_circle(Graphene.Point().init(cx, cy), r)
        snapshot.append_stroke(circle.to_path(), stroke, track)
        if fraction <= 0.0:
            return
        arc = Gsk.PathBuilder.new()
        if fraction >= 0.999:
            arc.add_circle(Graphene.Point().init(cx, cy), r)
        else:
            end = -math.pi / 2 + 2 * math.pi * fraction
            arc.move_to(cx, cy - r)
            arc.svg_arc_to(r, r, 0, fraction > 0.5, True, cx + r * math.cos(end), cy + r * math.sin(end))
        snapshot.append_stroke(arc.to_path(), stroke, color)

    def do_snapshot(self, snapshot) -> None:
        w, h = self.get_width(), self.get_height()
        cx, cy = w / 2, h / 2
        blue = Gdk.RGBA()
        blue.parse("#3584e4")
        green = Gdk.RGBA()
        green.parse("#2ec27e")
        both = self.send_active and self.recv_active
        outer_w = 2.8 if both else self.WIDTH
        r_outer = min(w, h) / 2 - outer_w / 2
        if both:
            self._draw_ring(snapshot, cx, cy, r_outer, outer_w, self.send_fraction, blue)
            self._draw_ring(snapshot, cx, cy, r_outer - 4.4, 2.4, self.recv_fraction, green)
        elif self.send_active:
            self._draw_ring(snapshot, cx, cy, r_outer, outer_w, self.send_fraction, blue)
        elif self.recv_active:
            self._draw_ring(snapshot, cx, cy, r_outer, outer_w, self.recv_fraction, green)


class DeviceTile(Gtk.Box):
    """One nearby device: avatar, name, state. Click to send, or drop files on it."""

    def __init__(self, win: "AwdlWindow", peer: dict) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=4, valign=Gtk.Align.START)
        self.win, self.peer = win, peer
        self.add_css_class("awdl-tile")
        self.set_size_request(118, -1)
        self.overlay = Gtk.Overlay()
        # 8 px margin around the 64 px avatar gives room for two concentric rings without shifting layout.
        self.avatar = Gtk.Box(halign=Gtk.Align.CENTER, valign=Gtk.Align.CENTER,
                              margin_top=8, margin_bottom=8, margin_start=8, margin_end=8)
        self.avatar.add_css_class("awdl-avatar")
        self.icon = Gtk.Image(pixel_size=32, hexpand=True,
                              halign=Gtk.Align.CENTER, valign=Gtk.Align.CENTER)
        self.avatar.append(self.icon)
        self.overlay.set_child(self.avatar)
        self.ring = ProgressRing()
        self.overlay.add_overlay(self.ring)
        self.overlay.set_halign(Gtk.Align.CENTER)
        self.append(self.overlay)
        self.name = Gtk.Label(ellipsize=Pango.EllipsizeMode.END, max_width_chars=14, justify=Gtk.Justification.CENTER)
        self.append(self.name)
        self.state = Gtk.Label(ellipsize=Pango.EllipsizeMode.END, max_width_chars=18)
        self.state.add_css_class("dim-label")
        self.state.add_css_class("awdl-tile-state")
        self.append(self.state)
        self.state_second = Gtk.Label(ellipsize=Pango.EllipsizeMode.END, max_width_chars=18, visible=False)
        self.state_second.add_css_class("dim-label")
        self.state_second.add_css_class("awdl-tile-state")
        self.append(self.state_second)
        drop = Gtk.DropTarget.new(Gdk.FileList, Gdk.DragAction.COPY)
        drop.connect("enter", lambda *_: (self.add_css_class("drop-hover"), Gdk.DragAction.COPY)[1])
        drop.connect("leave", lambda *_: self.remove_css_class("drop-hover"))
        drop.connect("drop", self._on_drop)
        self.add_controller(drop)
        self.set_cursor(Gdk.Cursor.new_from_name("pointer"))
        self.update(peer)

    @staticmethod
    def _format_one(t: dict, compact: bool = False) -> tuple[bool, float, str]:
        st = t.get("state")
        total = int(t.get("total") or 0)
        done = int(t.get("done") or 0)
        is_in = t.get("direction") == "in"
        arrow = "↓ " if is_in else "↑ "
        if st == "waiting":
            return True, 0.0, (f"{arrow}Waiting…" if compact else "Waiting…")
        if st == "sending":
            frac = min(1.0, done / total) if total else 0.0
            lbl = f"{arrow}{int(frac * 100)} %" if compact else (f"Sending {int(frac * 100)} %" if total else "Sending…")
            return True, frac, lbl
        if st == "receiving":
            frac = min(1.0, done / total) if total else 0.0
            if total:
                lbl = f"{arrow}{int(frac * 100)} %" if compact else f"Receiving {int(frac * 100)} %"
            else:
                lbl = f"{arrow}{human_size(done)}" if (compact and done) else (f"Receiving {human_size(done)}" if done else "Receiving…")
            return True, frac, lbl
        if st == "done":
            return False, 1.0, (f"{arrow}Received" if (compact and is_in) else (f"{arrow}Sent" if compact else ("Received" if is_in else "Sent")))
        if st == "declined":
            return False, 0.0, "Declined"
        if st == "cancelled":
            return False, 0.0, "Cancelled"
        return False, 0.0, "Failed"

    def update(self, peer: dict, transfers: Optional[dict] = None) -> None:
        self.peer = peer
        self.icon.set_from_gicon(Gio.ThemedIcon.new_from_names(KIND_ICONS.get(peer.get("kind"), KIND_ICONS["computer"])))
        self.name.set_label(peer.get("name") or "Apple device")
        self.set_tooltip_text(f"{peer.get('name')}  ·  {peer.get('model') or 'Apple device'}")
        t_out = (transfers or {}).get("out")
        t_in = (transfers or {}).get("in")
        out_busy = bool(t_out and t_out.get("state") in ("waiting", "sending"))
        in_busy = bool(t_in and t_in.get("state") in ("receiving",))
        self.avatar.set_css_classes(["awdl-avatar"] + (["busy"] if (out_busy or in_busy) else []))

        send_active, send_frac, send_lbl = (False, 0.0, "")
        recv_active, recv_frac, recv_lbl = (False, 0.0, "")
        both_active = out_busy and in_busy
        if t_out:
            send_active, send_frac, send_lbl = self._format_one(t_out, compact=both_active)
        if t_in:
            recv_active, recv_frac, recv_lbl = self._format_one(t_in, compact=both_active)

        self.ring.set_progress(
            send_active=out_busy,
            send_fraction=send_frac,
            recv_active=in_busy,
            recv_fraction=recv_frac,
        )

        if both_active:
            self.state.set_label(send_lbl)
            self.state_second.set_label(recv_lbl)
            self.state_second.set_visible(True)
        elif out_busy:
            self.state.set_label(send_lbl)
            self.state_second.set_visible(False)
        elif in_busy:
            self.state.set_label(recv_lbl)
            self.state_second.set_visible(False)
        else:
            # Show whichever finished most recently (or model when idle).
            latest = (transfers or {}).get("latest")
            if latest:
                _a, _f, lbl = self._format_one(latest, compact=False)
                self.state.set_label(lbl)
            else:
                self.state.set_label(peer.get("model") or ("" if peer.get("resolved") else "…"))
            self.state_second.set_visible(False)

    def _on_drop(self, _target, value, _x, _y) -> bool:
        self.remove_css_class("drop-hover")
        files = [f for f in value.get_files() if f.get_path()]
        if files:
            self.win.send_files(self.peer, files)
        return True


@dataclass
class Sent:
    """What went into a transfer: files, or a text with its title."""

    files: list = field(default_factory=list)
    text: Optional[tuple[str, str]] = None
    cleanup_dir: Optional[Path] = None  # ours, to be removed once nobody needs the files


class AwdlWindow(Adw.ApplicationWindow):
    def __init__(self, app: "AwdlApp") -> None:
        super().__init__(application=app, title="AWDL", default_width=560, default_height=680)
        self.app = app
        self.tiles: dict[str, DeviceTile] = {}
        self.transfers: dict[str, dict] = {}  # by ID, the one that changed last at the end
        self.sent: dict[str, Sent] = {}  # what we sent and may have to send again, by transfer ID
        self.active_transfers: dict[str, dict] = {}  # transfer id -> transfer dict
        self.transfer_rows: dict[str, Adw.ActionRow] = {}
        self.rates: dict[str, RateMeter] = {}
        self.trusted_rows: dict[str, Adw.ActionRow] = {}
        self.pending_send: list[Gio.File] = []
        self.pending_text: Optional[tuple[str, str]] = None  # (text, title)
        self.pending_cleanup: Optional[Path] = None
        self.display_server = None
        self.display_url: str = ""
        self.browsing = False

        view = Adw.ToolbarView()
        header = Adw.HeaderBar()
        self.power = Gtk.Switch(valign=Gtk.Align.CENTER, tooltip_text="Turn AWDL on or off")
        self.power_handler = self.power.connect("notify::active", self._on_power)
        header.pack_end(self.power)
        view.add_top_bar(header)
        self.toasts = Adw.ToastOverlay()
        view.set_content(self.toasts)
        self.set_content(view)

        self.stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        self.toasts.set_child(self.stack)

        self.status = Adw.StatusPage(icon_name="network-wireless-symbolic")
        self.status_button = Gtk.Button(label="Turn On", halign=Gtk.Align.CENTER)
        self.status_button.add_css_class("pill")
        self.status_button.add_css_class("suggested-action")
        self.status_button.connect("clicked", lambda *_: self.app.backend.call("SetEnabled", GLib.Variant("(b)", (True,))))
        self.status.set_child(self.status_button)
        self.stack.add_named(self.status, "status")

        page = Adw.PreferencesPage()
        self.stack.add_named(page, "main")

        self.send_banner = Adw.Banner(revealed=False, button_label="Cancel")
        self.send_banner.connect("button-clicked", lambda *_: self._clear_pending())

        recv = Adw.PreferencesGroup(title="This Computer")
        # The name iPhones and Macs show for us; the service cleans it (no control characters,
        # at most 63 characters) and remembers it
        self.name_row = Adw.EntryRow(title="Name", show_apply_button=True)
        self.name_row.connect("apply", self._on_name_apply)
        recv.add(self.name_row)
        # The choices: a mode, and for how many seconds (0: until it is changed)
        self._modes = (("off", 0), ("contacts", 0), ("everyone", 600), ("everyone", 0))
        self.mode_row = Adw.ComboRow(
            title="Receiving",
            model=Gtk.StringList.new([RECEIVE_NAMES[mode] + (" for 10 Minutes" if seconds else "")
                                      for mode, seconds in self._modes]),
        )
        self.mode_handler = self.mode_row.connect("notify::selected", self._on_mode)
        recv.add(self.mode_row)
        self.contacts_row = Adw.EntryRow(
            title="Contact Emails / Phones (for Contacts-Only BLE Wake)",
            show_apply_button=True,
        )
        self.contacts_row.connect("apply", self._on_contacts_apply)
        recv.add(self.contacts_row)
        page.add(recv)

        nearby = Adw.PreferencesGroup(title="Nearby")
        clip_btn = Gtk.Button(label="Send Clipboard", valign=Gtk.Align.CENTER)
        clip_btn.add_css_class("flat")
        clip_btn.connect("clicked", self._on_send_clipboard)
        nearby.set_header_suffix(clip_btn)
        self.nearby_hint = Gtk.Label(wrap=True, xalign=0,
                                     label="Looking for devices… On an iPhone or iPad, set AirDrop to "
                                           "Everyone for 10 Minutes (or add your email/phone above for Contacts Only).")
        self.nearby_hint.add_css_class("dim-label")
        self.spinner = Gtk.Spinner(spinning=True)
        hint_box = Gtk.Box(spacing=10, margin_top=6, margin_bottom=6)
        hint_box.append(self.spinner)
        hint_box.append(self.nearby_hint)
        self.flow = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, homogeneous=True,
                                valign=Gtk.Align.START,
                                max_children_per_line=4, min_children_per_line=2,
                                column_spacing=6, row_spacing=6)
        # A click, or Enter and Space on the tile the keyboard is at
        self.flow.connect("child-activated", lambda _f, child: self.pick_and_send(child.get_child().peer))
        holder = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        holder.append(self.send_banner)
        holder.append(hint_box)
        holder.append(self.flow)
        nearby.add(holder)
        page.add(nearby)

        clip_group = Adw.PreferencesGroup(title="Shared Clipboard")
        self.clip_row = Adw.SwitchRow(title="Copy on One, Paste on Another")
        self.clip_handler = self.clip_row.connect(
            "notify::active", lambda row, _p: self.app.clipboard.set_on(row.get_active()))
        clip_group.add(self.clip_row)
        self.clip_apple_row = Adw.ActionRow(title="Apple Account")
        self.clip_import = Gtk.Button(label="Import…", valign=Gtk.Align.CENTER)
        self.clip_import.connect("clicked", self._on_clip_import)
        self.clip_forget = Gtk.Button(icon_name="user-trash-symbolic", valign=Gtk.Align.CENTER, visible=False,
                                      tooltip_text="Remove the account's files from this computer")
        self.clip_forget.add_css_class("flat")
        self.clip_forget.connect("clicked", lambda *_: self.app.clipboard.forget_identity())
        self.clip_apple_row.add_suffix(self.clip_import)
        self.clip_apple_row.add_suffix(self.clip_forget)
        clip_group.add(self.clip_apple_row)
        self.clip_pair_row = Adw.ActionRow(
            title="Pair a Mac", subtitle="Both ways: text, pictures and files. Needs a small helper on the Mac.")
        pair_btn = Gtk.Button(label="Pair…", valign=Gtk.Align.CENTER)
        pair_btn.connect("clicked", self._on_clip_pair)
        self.clip_pair_row.add_suffix(pair_btn)
        clip_group.add(self.clip_pair_row)
        self.clip_group, self.clip_devs = clip_group, {}
        self.pair_dialog: Optional[Adw.AlertDialog] = None
        page.add(clip_group)

        disp_group = Adw.PreferencesGroup(title="Wireless Second Display")
        self.display_row = Adw.SwitchRow(
            title="Extend Screen to iPad / Tablet",
            subtitle="Creates a virtual monitor with a one-time paired session link",
        )
        self.display_handler = self.display_row.connect("notify::active", self._on_display_toggle)
        disp_group.add(self.display_row)
        self.display_actions_row = Adw.ActionRow(
            title="Display Ready",
            subtitle="Push the one-time link to your iPad over AWDL or copy it",
            visible=False,
        )
        disp_btns = Gtk.Box(spacing=6, valign=Gtk.Align.CENTER)
        self.display_push_btn = Gtk.Button(label="Send to Device")
        self.display_push_btn.add_css_class("suggested-action")
        self.display_push_btn.connect("clicked", self._on_display_push)
        disp_copy_btn = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text="Copy one-time link")
        disp_copy_btn.add_css_class("flat")
        disp_copy_btn.connect("clicked", self._on_display_copy)
        disp_btns.append(self.display_push_btn)
        disp_btns.append(disp_copy_btn)
        self.display_actions_row.add_suffix(disp_btns)
        disp_group.add(self.display_actions_row)
        page.add(disp_group)

        self.trusted_group = Adw.PreferencesGroup(title="Known Devices", visible=False)
        page.add(self.trusted_group)

        self.transfers_group = Adw.PreferencesGroup(title="Transfers", visible=False)
        clear = Gtk.Button(label="Clear", valign=Gtk.Align.CENTER)
        clear.add_css_class("flat")
        clear.connect("clicked", self._on_clear)
        self.transfers_group.set_header_suffix(clear)
        page.add(self.transfers_group)

        drop = Gtk.DropTarget.new(Gdk.FileList, Gdk.DragAction.COPY)
        drop.connect("drop", lambda _t, value, *_: (self._set_pending([f for f in value.get_files() if f.get_path()]), True)[1])
        self.add_controller(drop)
        self.connect("notify::visible", lambda *_: self._sync_browse())
        self.connect("close-request", self._on_close)

    # ------------------------------------------------------------- state

    def apply_state(self, st: dict) -> None:
        self.state = st
        self.power.handler_block(self.power_handler)
        wanted = bool(st.get("wanted", st.get("enabled")))
        self.power.set_active(wanted)
        self.power.set_sensitive(st.get("available", False) or wanted)  # what is on can always be turned off
        self.power.handler_unblock(self.power_handler)
        status = st.get("status")
        if not st.get("available", True) or status == "unavailable":
            self.status.set_title("AWDL Isn’t Available")
            self.status.set_description(esc(st.get("detail") or "This Wi-Fi driver has no AWDL interface (awdl0)."))
            self.status_button.set_visible(False)
            self.stack.set_visible_child_name("status")
        elif status == "starting":
            self.status.set_title("Starting AWDL…")
            self.status.set_description("Bringing up the peer-to-peer Wi-Fi link (about 20 seconds).")
            self.status_button.set_visible(False)
            self.stack.set_visible_child_name("status")
        elif status == "error":
            self.status.set_title("AWDL Didn’t Start")
            again = "\n\nIt will be tried again by itself." if wanted else ""
            why = (st.get("detail") or "").removeprefix("AWDL did not start: ")
            self.status.set_description(esc(why[:1].upper() + why[1:] + again))
            self.status_button.set_label("Try Now")
            self.status_button.set_visible(True)
            self.stack.set_visible_child_name("status")
        elif not st.get("enabled"):
            self.status.set_title("AWDL Is Off")
            self.status_button.set_label("Turn On")
            self.status.set_description(esc(st.get("detail") or "Share files with iPhones, iPads and Macs nearby."))
            self.status_button.set_visible(True)
            self.stack.set_visible_child_name("status")
        elif self.stack.get_visible_child_name() != "main":
            self.stack.set_visible_child_name("main")
            # Don't land in the name field: a stray key would replace the name
            GLib.idle_add(lambda: (self.set_focus(None), False)[1])
        if st.get("name") and self.name_row.get_text() != st["name"] and not self._name_focused():
            self.name_row.set_text(st["name"])
        mode = str(st.get("receive_mode") or ("everyone" if st.get("discoverable", st.get("receiving")) else "off"))
        limit = time_limit(st)
        idx = next((i for i, (m, seconds) in enumerate(self._modes) if m == mode and bool(seconds) == bool(limit)), 0)
        self.mode_row.handler_block(self.mode_handler)
        self.mode_row.set_selected(idx)
        self.mode_row.handler_unblock(self.mode_handler)
        name = st.get("name") or "this computer"
        trusted_n = int(st.get("trusted_count") or 0)
        if mode == "everyone":
            # Short with a limit: a long subtitle leaves no room for the choice itself
            self.mode_row.set_subtitle(esc(limit[0].upper() + limit[1:] if limit else f"Everyone nearby can send to “{name}”"))
        elif mode == "contacts":
            self.mode_row.set_subtitle(esc(f"Only your {trusted_n} known device(s) can send to “{name}”"))
        else:
            self.mode_row.set_subtitle(esc(f"Others can’t send to “{name}”"))
        self._sync_browse()

    def apply_trusted(self, devices: list[dict]) -> None:
        for did, row in list(self.trusted_rows.items()):
            self.trusted_group.remove(row)
            del self.trusted_rows[did]
        for dev in devices:
            row = Adw.ActionRow(
                title=esc(dev.get("name") or "Known Device"),
                subtitle=esc(f"{dev.get('model') or 'Device'} · Auto-accept enabled"),
            )
            rm = Gtk.Button(icon_name="user-trash-symbolic", tooltip_text="Remove trusted device",
                            valign=Gtk.Align.CENTER)
            rm.add_css_class("flat")
            did = str(dev["id"])
            rm.connect("clicked", lambda _b, i=did: self.app.backend.call(
                "UntrustDevice", GLib.Variant("(s)", (i,)), done=self._toast_error))
            row.add_suffix(rm)
            self.trusted_rows[did] = row
            self.trusted_group.add(row)
        self.trusted_group.set_visible(bool(devices))

    def apply_contacts(self, contacts: list[str]) -> None:
        text = ", ".join(contacts)
        if self.contacts_row.get_text() != text and not self._widget_focused(self.contacts_row):
            self.contacts_row.set_text(text)

    def _sync_browse(self) -> None:
        want = self.get_visible() and bool(getattr(self, "state", {}).get("enabled"))
        if want != self.browsing:
            self.browsing = want
            self.app.backend.call("Browse", GLib.Variant("(b)", (want,)))

    def apply_peers(self, peers: list[dict]) -> None:
        seen = set()
        for p in peers:
            seen.add(p["id"])
            tile = self.tiles.get(p["id"])
            if tile is None:
                tile = DeviceTile(self, p)
                self.tiles[p["id"]] = tile
                self.flow.append(tile)
            tile.update(p, self._transfers_with(p))
        for pid in list(self.tiles):
            if pid not in seen:
                tile = self.tiles.pop(pid)
                self.flow.remove(tile.get_parent())
        self.spinner.set_visible(not peers)
        self.nearby_hint.set_visible(not peers)

    def sync_transfers(self, transfers: list[dict]) -> None:
        """Show exactly the service's list. What it no longer knows (it was restarted) goes: a row
        left at "Receiving…" would never move again, and the tray icon would stay busy."""
        known = {str(t.get("id") or "") for t in transfers}
        for tid in [i for i in self.transfer_rows if i not in known]:
            self._drop_transfer(tid)
        for t in transfers:
            self.apply_transfer(t, announce=False)
        self.transfers_group.set_visible(bool(self.transfer_rows))

    def _drop_transfer(self, tid: str) -> None:
        row = self.transfer_rows.pop(tid, None)
        if row is not None:
            self.transfers_group.remove(row)
        self.active_transfers.pop(tid, None)
        self.rates.pop(tid, None)
        self._forget_sent(tid)
        t = self.transfers.pop(tid, None)
        if t is not None:
            self._update_tiles(t)

    @staticmethod
    def _is_with(t: dict, peer: dict) -> bool:
        """This transfer is with that device. Its name only if the service did not know better: two
        devices may have the same one."""
        return t["peer_id"] == peer["id"] if t.get("peer_id") else t.get("peer") == peer.get("name")

    def _transfers_with(self, peer: dict) -> dict:
        """What the tile of a device shows: a transfer under way in each direction, and the latest."""
        mine = [t for t in self.transfers.values() if self._is_with(t, peer)]
        out = {"out" if t.get("direction") == "out" else "in": t for t in mine if t.get("state") in ACTIVE}
        if mine:
            out["latest"] = mine[-1]
        return out

    def _update_tiles(self, t: dict) -> None:
        for tile in self.tiles.values():
            if self._is_with(t, tile.peer):
                tile.update(tile.peer, self._transfers_with(tile.peer))

    def apply_transfer(self, t: dict, announce: bool = True) -> None:
        tid = str(t.get("id") or "")
        st = t.get("state")
        if st in ACTIVE:
            self.active_transfers[tid] = t
        else:
            self.active_transfers.pop(tid, None)
        self.transfers.pop(tid, None)
        self.transfers[tid] = t
        self._update_tiles(t)
        if st == "done":
            self._forget_sent(tid)
        row = self.transfer_rows.get(tid)
        if row is None:
            row = Adw.ActionRow()
            row.shown = None
            row.icon = Gtk.Image(icon_name="folder-download-symbolic" if t["direction"] == "in"
                                 else "document-send-symbolic")
            row.add_prefix(row.icon)
            row.buttons = Gtk.Box(spacing=6, valign=Gtk.Align.CENTER)
            row.add_suffix(row.buttons)
            self.transfer_rows[tid] = row
            self.transfers_group.add(row)
            self.transfers_group.set_visible(True)
        files = t.get("files") or []
        if t["direction"] == "in" and t.get("paths"):
            files = [os.path.basename(p) for p in t["paths"]]  # as saved: "photo (1).jpg"
        what = files[0] if len(files) == 1 else f"{len(files)} items"
        verb = "from" if t["direction"] == "in" else "to"
        row.set_title(esc(f"{what} {verb} {t.get('peer')}"))
        st = t.get("state")
        proto = " · HTTP/3" if t.get("transport") == "h3" else ""
        sub = {"waiting": "Waiting for them to accept…", "receiving": "Receiving…",
               "done": ("Received" if t["direction"] == "in" else "Sent") + proto,
               "declined": "Declined", "cancelled": "Cancelled",
               "failed": f"Failed: {t.get('error') or 'unknown error'}"}.get(st, st)
        done_b = int(t.get("done") or 0)
        total_b = int(t.get("total") or 0)
        speed = ""
        if st in ("sending", "receiving"):
            meter = self.rates.setdefault(tid, RateMeter())
            meter.add(done_b)
            speed = meter.text(total_b)
            speed = f" · {speed}" if speed else ""
        else:
            self.rates.pop(tid, None)
        if st == "sending" and total_b:
            sub = f"Sending · {human_size(done_b)} of {human_size(total_b)}{speed}{proto}"
        elif st == "receiving":
            if total_b and done_b:
                sub = f"Receiving · {human_size(done_b)} of {human_size(total_b)}{speed}{proto}"
            elif done_b:
                sub = f"Receiving · {human_size(done_b)}{speed}{proto}"
        row.set_subtitle(esc(sub))
        # New buttons only when they differ: with a new Cancel button several times a second, a click
        # on it began on one button and ended on the next, and did nothing
        shown = "active" if st in ACTIVE else (st, tuple(t.get("paths") or ()), tid in self.sent)
        if shown == row.shown:
            return
        row.shown = shown
        child = row.buttons.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            row.buttons.remove(child)
            child = nxt
        if st in ACTIVE:
            b = Gtk.Button(icon_name="process-stop-symbolic", tooltip_text="Cancel")
            b.add_css_class("flat")
            b.connect("clicked", lambda *_: self.app.backend.call("Cancel", GLib.Variant("(s)", (tid,))))
            row.buttons.append(b)
        elif tid in self.sent:  # declined, failed or cancelled
            b = Gtk.Button(label="Try Again")
            b.add_css_class("flat")
            b.connect("clicked", lambda *_: self.send_again(tid))
            row.buttons.append(b)
        if st == "done" and t["direction"] == "in" and t.get("paths"):
            paths = list(t["paths"])
            c = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text="Copy to Clipboard")
            c.add_css_class("flat")
            c.connect("clicked", lambda *_: (
                self.app.copy_files_to_clipboard(paths),
                self.toasts.add_toast(Adw.Toast(title=esc(f"Copied {what} to clipboard"), timeout=3)),
            ))
            o = Gtk.Button(label="Open")
            o.add_css_class("flat")
            o.connect("clicked", lambda *_: self.app.open_uri(Gio.File.new_for_path(paths[0])))
            f = Gtk.Button(icon_name="folder-open-symbolic", tooltip_text="Show in Folder")
            f.add_css_class("flat")
            f.connect("clicked", lambda *_: self.app.show_in_folder(paths[0]))
            row.buttons.append(c)
            row.buttons.append(o)
            row.buttons.append(f)
            if not announce:
                pass
            elif t.get("trusted"):
                self.toasts.add_toast(Adw.Toast(title=esc(f"Received & copied {what} from {t.get('peer')}"), timeout=4))
            else:
                self.toasts.add_toast(Adw.Toast(title=esc(f"Received {what} from {t.get('peer')}"), timeout=4))

    # ------------------------------------------------------------ actions

    def _on_power(self, sw, _p) -> None:
        self.app.backend.call("SetEnabled", GLib.Variant("(b)", (sw.get_active(),)), done=self._toast_error)

    def _on_mode(self, row, _p) -> None:
        idx = row.get_selected()
        self.app.set_receive_mode(*(self._modes[idx] if 0 <= idx < len(self._modes) else ("off", 0)))

    def _on_contacts_apply(self, row) -> None:
        parts = [c.strip() for c in row.get_text().split(",") if c.strip()]

        def done(out, err) -> None:
            if err is not None:
                self._toast_error(out, err)
            else:
                n = len(out[0]) if out else 0
                self.toasts.add_toast(Adw.Toast(title=esc(f"Saved {n} contact hash(es) for BLE wake"), timeout=3))

        self.app.backend.call("SetContacts", GLib.Variant("(as)", (parts,)), done=done)

    def _widget_focused(self, widget) -> bool:
        focus = self.get_focus()
        return focus is not None and (focus == widget or focus.is_ancestor(widget))

    def _name_focused(self) -> bool:
        return self._widget_focused(self.name_row)

    @staticmethod
    def _parse_uri_paths(raw: str) -> list[Path]:
        paths: list[Path] = []
        for line in raw.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s in ("copy", "cut"):
                continue
            if s.startswith("file://"):
                p = Path(unquote(urlparse(s).path))
            elif s.startswith("/"):
                p = Path(s)
            else:
                continue
            if p.is_file() or p.is_dir():
                paths.append(p)
        return paths

    def _on_send_clipboard(self, _b) -> None:
        cb = Gdk.Display.get_default().get_clipboard()
        formats = cb.get_formats()
        mimes = set(formats.get_mime_types() or [])

        def _try_text() -> None:
            def _got_text(_cb, res) -> None:
                try:
                    text = cb.read_text_finish(res)
                except GLib.Error:
                    text = ""
                if not text or not text.strip():
                    self.toasts.add_toast(Adw.Toast(title="Clipboard has no files, photo, URL, or text", timeout=3))
                    return
                uri_paths = self._parse_uri_paths(text)
                if uri_paths:
                    self._set_pending([Gio.File.new_for_path(str(p)) for p in uri_paths])
                    return
                self._set_pending_text(text.strip(), "Clipboard")

            cb.read_text_async(None, _got_text)

        def _try_image() -> None:
            def _got_tex(_cb, res) -> None:
                try:
                    tex = cb.read_texture_finish(res)
                except GLib.Error:
                    tex = None
                if tex is None:
                    _try_text()
                    return
                tmp_dir = Path(tempfile.mkdtemp(prefix="aurora-clip-"))
                out_png = tmp_dir / f"Clipboard-{time.strftime('%Y%m%d-%H%M%S')}.png"
                try:
                    tex.save_to_png(str(out_png))
                except Exception:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                    _try_text()
                    return
                self._set_pending([Gio.File.new_for_path(str(out_png))], cleanup_dir=tmp_dir)

            cb.read_texture_async(None, _got_tex)

        if "text/uri-list" in mimes or "x-special/gnome-copied-files" in mimes:
            def _got_uris(_cb, res) -> None:
                try:
                    stream, _mime = cb.read_finish(res)
                    data = stream.read_bytes(1024 * 1024, None).get_data()
                    stream.close(None)
                except Exception:
                    data = b""
                paths = self._parse_uri_paths(data.decode("utf-8", errors="replace")) if data else []
                if paths:
                    self._set_pending([Gio.File.new_for_path(str(p)) for p in paths])
                elif any(m.startswith("image/") for m in mimes):
                    _try_image()
                else:
                    _try_text()

            cb.read_async(["text/uri-list", "x-special/gnome-copied-files"], GLib.PRIORITY_DEFAULT, None, _got_uris)
            return

        if any(m.startswith("image/") for m in mimes):
            _try_image()
            return

        _try_text()

    def apply_clipboard(self, st: dict) -> None:
        self.clip_row.handler_block(self.clip_handler)
        self.clip_row.set_active(bool(st["on"]))
        self.clip_row.handler_unblock(self.clip_handler)
        self.clip_row.set_subtitle(esc(st["status"]))
        self.clip_apple_row.set_subtitle(
            "What you copy on your iPhone, iPad or Mac can be pasted here" if st["apple"] else
            "Paste what you copy on an iPhone, iPad or Mac. Needs files from a Mac of yours; see the README.")
        self.clip_import.set_visible(not st["apple"])
        self.clip_forget.set_visible(st["apple"])
        paired = {d["id"]: d for d in st["paired"]}
        for ident in [i for i in self.clip_devs if i not in paired]:
            self.clip_group.remove(self.clip_devs.pop(ident))
        for ident, dev in paired.items():
            row = self.clip_devs.get(ident)
            if row is None:
                row = self.clip_devs[ident] = Adw.ActionRow(title=esc(dev["name"]))
                remove = Gtk.Button(icon_name="user-trash-symbolic", valign=Gtk.Align.CENTER,
                                    tooltip_text="Stop sharing the clipboard with this Mac")
                remove.add_css_class("flat")
                remove.connect("clicked", lambda _b, i=ident: self.app.clipboard.remove_device(i))
                row.add_suffix(remove)
                self.clip_group.add(row)
            row.set_subtitle("Off" if not st["on"] else "Connected" if dev["online"] else "Not reachable")

    PAIR_COMMAND = "curl -fsSL https://raw.githubusercontent.com/m0d16l14n1/aurora-awdl/main/mac/install.sh | bash"

    def _show_pair_dialog(self, dlg: Optional[Adw.AlertDialog]) -> None:
        """One at a time; None: only close it."""
        old, self.pair_dialog = self.pair_dialog, dlg
        if old is not None:
            old.force_close()
        if dlg is not None:
            dlg.present(self)

    def _on_clip_pair(self, _b) -> None:
        dlg = Adw.AlertDialog(heading="Pair a Mac", body=(
            "On the Mac, in the same network as this computer, open Terminal and run the command below. It is "
            "also in the README on github.com/m0d16l14n1/aurora-awdl, to copy it there. It installs the helper "
            "and then looks for this computer."))
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        cmd = Gtk.Label(label=self.PAIR_COMMAND, selectable=True, wrap=True, wrap_mode=Pango.WrapMode.CHAR, xalign=0)
        cmd.add_css_class("monospace")
        plain = Pango.AttrList()
        plain.insert(Pango.attr_insert_hyphens_new(False))  # they would be typed as well
        cmd.set_attributes(plain)
        wait = Gtk.Box(spacing=8, halign=Gtk.Align.CENTER)
        wait.append(Adw.Spinner())
        wait.append(Gtk.Label(label="Waiting for the Mac"))
        box.append(cmd)
        box.append(wait)
        dlg.set_extra_child(box)
        dlg.add_response("close", "Cancel")
        dlg.set_close_response("close")

        def closed(d, _r) -> None:
            if self.pair_dialog is d:
                self.pair_dialog = None
                self.app.clipboard.close_pairing()
        dlg.connect("response", closed)
        self._show_pair_dialog(dlg)
        self.app.clipboard.open_pairing()

    def ask_pair(self, name: str, code: str) -> None:
        dlg = Adw.AlertDialog(heading=f"Pair with “{name}”?", body="Does the Mac show the same number?")
        digits = Gtk.Label(label=f"{code[:3]} {code[3:]}")
        digits.add_css_class("title-1")
        dlg.set_extra_child(digits)
        dlg.add_response("no", "Cancel")
        dlg.add_response("yes", "Same Number")
        dlg.set_response_appearance("yes", Adw.ResponseAppearance.SUGGESTED)
        dlg.set_close_response("no")

        def answered(d, response: str) -> None:
            if self.pair_dialog is d:
                self.pair_dialog = None
                self.app.clipboard.pair_answer(response == "yes")
        dlg.connect("response", answered)
        self._show_pair_dialog(dlg)

    def pair_ended(self, name: str, why: str) -> None:
        self._show_pair_dialog(None)
        self.toasts.add_toast(Adw.Toast(title=esc(f"Paired with {name}" if name else why), timeout=5))

    def _on_clip_import(self, _b) -> None:
        def done(what: str, why: str) -> None:
            text = f"Imported. It works for {what}." if what else f"Not imported: {why}"
            GLib.idle_add(lambda: self.toasts.add_toast(Adw.Toast(title=esc(text), timeout=6)) and False)

        def picked(dialog, res) -> None:
            try:
                folder = dialog.select_folder_finish(res)
            except GLib.Error:
                return
            if folder is not None and folder.get_path():
                self.app.clipboard.import_identity(Path(folder.get_path()), done)

        Gtk.FileDialog(title="Folder with the files from your Mac", accept_label="Import").select_folder(
            self, None, picked)

    def _on_display_toggle(self, row, _p) -> None:
        active = row.get_active()
        if not active:
            self._stop_display_server()
            return
        row.set_sensitive(False)
        row.set_subtitle("Starting virtual display… (approve the desktop screen share prompt)")

        def _start_bg() -> None:
            from .sidecar import DisplayServer
            srv = DisplayServer(ifname="awdl0", source="auto", enable_input=True, require_auth=True,
                                on_end=lambda: GLib.idle_add(self._on_display_ended, srv))
            try:
                urls = srv.start()
            except Exception as exc:
                GLib.idle_add(self._on_display_started, None, [], str(exc))
                return
            GLib.idle_add(self._on_display_started, srv, urls, "")

        threading.Thread(target=_start_bg, name="awdl-display-start", daemon=True).start()

    def _on_display_started(self, srv, urls: list[str], err: str) -> bool:
        self.display_row.set_sensitive(True)
        if srv is not None and srv.hub.over:
            threading.Thread(target=srv.stop, daemon=True).start()
            srv, err = None, "no picture from the desktop"
        if err or srv is None or not urls:
            self.display_row.handler_block(self.display_handler)
            self.display_row.set_active(False)
            self.display_row.handler_unblock(self.display_handler)
            self.display_row.set_subtitle("Creates a virtual monitor with a one-time paired session link")
            self.display_actions_row.set_visible(False)
            self.toasts.add_toast(Adw.Toast(title=esc(f"Display did not start: {err or 'cancelled'}"), timeout=5))
            return False
        self.display_server = srv
        self.display_url = urls[0]
        backend = srv.hub.active_backend
        self.display_row.set_subtitle(esc(f"Active ({backend}) · One-time pairing link ready"))
        self.display_actions_row.set_subtitle(esc(self.display_url))
        self.display_actions_row.set_visible(True)
        return False

    def _on_display_ended(self, srv) -> bool:
        if srv is self.display_server:
            self.display_row.set_active(False)  # stops the rest of it
            self.toasts.add_toast(Adw.Toast(title="The second display ended", timeout=5))
        return False

    def _stop_display_server(self) -> None:
        srv = self.display_server
        self.display_server = None
        self.display_url = ""
        self.display_actions_row.set_visible(False)
        self.display_row.set_subtitle("Creates a virtual monitor with a one-time paired session link")
        if srv is not None:
            threading.Thread(target=srv.stop, daemon=True).start()

    def _on_display_push(self, _b) -> None:
        if not self.display_url:
            return
        self._set_pending_text(self.display_url, "Aurora Display")

    def _on_display_copy(self, _b) -> None:
        if not self.display_url:
            return
        self.app.copy_to_clipboard(self.display_url)
        self.toasts.add_toast(Adw.Toast(title="Copied one-time display link", timeout=3))

    def _on_name_apply(self, row) -> None:
        def done(out, err) -> None:
            if err is not None:
                self._toast_error(out, err)
                row.set_text((getattr(self, "state", {}) or {}).get("name") or "")
            elif out:
                if row.get_text() != out[0]:
                    row.set_text(out[0])
                self.toasts.add_toast(Adw.Toast(title=esc(f"Others now see “{out[0]}”"),
                                                timeout=3))
        self.app.backend.call("SetName", GLib.Variant("(s)", (row.get_text(),)), done=done)

    def _on_clear(self, _b) -> None:
        self.app.backend.call("ClearFinished")
        for tid in [i for i in self.transfer_rows if i not in self.active_transfers]:
            self._drop_transfer(tid)
        self.transfers_group.set_visible(bool(self.transfer_rows))

    def _toast_error(self, _out, err) -> None:
        if err is not None:
            self.toasts.add_toast(Adw.Toast(title=esc(error_text(err)), timeout=5))

    def _clear_pending(self) -> None:
        self.pending_send = []
        self.pending_text = None
        if self.pending_cleanup is not None:
            shutil.rmtree(self.pending_cleanup, ignore_errors=True)
            self.pending_cleanup = None
        self.send_banner.set_revealed(False)

    def _set_pending(self, files: list, cleanup_dir: Optional[Path] = None) -> None:
        if self.pending_cleanup is not None and self.pending_cleanup != cleanup_dir:
            shutil.rmtree(self.pending_cleanup, ignore_errors=True)
        self.pending_cleanup = cleanup_dir
        self.pending_text = None
        self.pending_send = files
        if files:
            n = len(files)
            self.send_banner.set_title(esc(f"Choose a device to send {files[0].get_basename() if n == 1 else f'{n} items'}"))
        self.send_banner.set_revealed(bool(files))

    def _set_pending_text(self, text: str, title: str) -> None:
        if self.pending_cleanup is not None:
            shutil.rmtree(self.pending_cleanup, ignore_errors=True)
            self.pending_cleanup = None
        self.pending_send = []
        self.pending_text = (text, title)
        label = "display link" if title == "Aurora Display" else (
            "URL" if text.startswith(("http://", "https://")) else "clipboard text"
        )
        self.send_banner.set_title(esc(f"Choose a device to send {label}"))
        self.send_banner.set_revealed(True)

    def pick_and_send(self, peer: dict) -> None:
        if self.pending_text:
            text, title = self.pending_text
            self._clear_pending()
            self.send_text(peer, text, title)
            return
        if self.pending_send:
            files, self.pending_send = self.pending_send, []
            cleanup = self.pending_cleanup
            self.pending_cleanup = None
            self.send_banner.set_revealed(False)
            self.send_files(peer, files, cleanup_dir=cleanup)
            return
        dialog = Gtk.FileDialog(title=f"Send to {peer.get('name')}", accept_label="Send")

        def _picked(d, res):
            try:
                model = d.open_multiple_finish(res)
            except GLib.Error:
                return
            files = [model.get_item(i) for i in range(model.get_n_items())]
            self.send_files(peer, [f for f in files if f.get_path()])
        dialog.open_multiple(self, None, _picked)

    def _remember(self, out, what: "Sent") -> None:
        """The service took it: keep what is needed to send it again, until it has arrived."""
        tid = str(out[0]) if out else ""
        t = self.transfers.get(tid)
        self.sent[tid] = what
        if not tid or (t is not None and t.get("state") == "done"):
            self._forget_sent(tid)
        elif t is not None:  # over before we heard its ID
            self.apply_transfer(t, announce=False)

    def _forget_sent(self, tid: str) -> None:
        what = self.sent.pop(tid, None)
        if what is not None and what.cleanup_dir is not None:
            shutil.rmtree(what.cleanup_dir, ignore_errors=True)

    def send_again(self, tid: str) -> None:
        """The same to the same device, once more."""
        what, t = self.sent.get(tid), self.transfers.get(tid)
        if what is None or t is None or t.get("state") in ACTIVE:
            return
        near = [p for p in self.app.peers if self._is_with(t, p)]
        if not near:  # an iPhone comes back under a new ID
            near = [p for p in self.app.peers if p.get("name") == t.get("peer")]
        if len(near) != 1:
            self.toasts.add_toast(Adw.Toast(title=esc(f"{t.get('peer')} is not nearby"), timeout=4))
            return
        del self.sent[tid]
        self.apply_transfer(t, announce=False)  # the button goes: the new transfer has it from here on
        self._send(near[0], what, instead_of=tid)

    def send_text(self, peer: dict, text: str, title: str) -> None:
        self._send(peer, Sent(text=(text, title)))

    def send_files(self, peer: dict, files: list, cleanup_dir: Optional[Path] = None) -> None:
        self._send(peer, Sent(files=[f for f in files if f.get_path()], cleanup_dir=cleanup_dir))

    def _send(self, peer: dict, what: Sent, instead_of: str = "") -> None:
        problems: list[str] = []
        worker: Optional[threading.Thread] = None

        def _done(out, err) -> None:
            if err is None:
                self._remember(out, what)
                return
            if worker is not None:
                worker.join(1.0)  # it knows better which file it was
            if instead_of in self.transfers:  # it can be tried once more
                self.sent[instead_of] = what
                self.apply_transfer(self.transfers[instead_of], announce=False)
            elif what.cleanup_dir is not None:
                shutil.rmtree(what.cleanup_dir, ignore_errors=True)
            if problems:
                self.toasts.add_toast(Adw.Toast(title=esc(problems[0]), timeout=5))
            else:
                self._toast_error(out, err)

        if what.text is not None:
            self.app.backend.call("SendText", GLib.Variant("(sss)", (peer["id"], *what.text)), done=_done)
            return
        # Hand files and folders over to the service, which must not open paths of ours itself
        paths = [Path(f.get_path()) for f in what.files]
        if not paths:
            if what.cleanup_dir is not None:
                shutil.rmtree(what.cleanup_dir, ignore_errors=True)
            return
        ours, theirs = outbox.socket_pair()
        fdlist = Gio.UnixFDList()
        handle = fdlist.append(theirs.fileno())
        theirs.close()

        def _hand_over() -> None:
            try:
                with ours:
                    outbox.offer(ours, paths)
            except (BrokenPipeError, ConnectionResetError):
                pass  # the service gave up; its answer says why
            except OSError as exc:
                name = os.path.basename(str(exc.filename or "")) or "a file"
                problems.append(f"Can’t send {name}: {exc.strerror or exc}")
            except ValueError as exc:
                problems.append(str(exc))

        worker = threading.Thread(target=_hand_over, name="awdl-offer", daemon=True)
        self.app.backend.call("SendFiles", GLib.Variant("(sh)", (peer["id"], handle)),
                              fdlist=fdlist, done=_done)
        worker.start()

    def _on_close(self, _w) -> bool:
        if self.app.background or self.app.tray_held:
            self.set_visible(False)
            return True
        return False


class AwdlApp(Adw.Application):
    def __init__(self) -> None:
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
        self.win: Optional[AwdlWindow] = None
        self.backend: Optional[Backend] = None
        self.background = False
        self.tray: Optional["Tray"] = None
        self.tray_held = False
        self.peers: list[dict] = []
        self.offers: dict[str, dict] = {}
        self.dialogs: dict[str, Adw.AlertDialog] = {}
        self._auto_copied: set[str] = set()
        self._clip_serial = 0  # counts what we put on the clipboard
        self.add_main_option("send", 0, GLib.OptionFlags.NONE, GLib.OptionArg.NONE,
                             "Pick a device for the files given", None)
        self.add_main_option("send-clipboard", 0, GLib.OptionFlags.NONE, GLib.OptionArg.NONE,
                             "Queue current clipboard (files, photo, URL, or text) to send", None)
        self.add_main_option("send-to", 0, GLib.OptionFlags.NONE, GLib.OptionArg.STRING,
                             "Pick files to send directly to a peer ID", "PEER_ID")
        self.add_main_option("background", 0, GLib.OptionFlags.NONE, GLib.OptionArg.NONE,
                             "Keep running without a window, for incoming requests", None)
        for name, accept in (("accept", True), ("decline", False)):
            act = Gio.SimpleAction.new(name, GLib.VariantType.new("s"))
            act.connect("activate", lambda _a, oid, acc=accept: self.answer(oid.get_string(), acc))
            self.add_action(act)
        link = Gio.SimpleAction.new("open-link", GLib.VariantType.new("s"))
        link.connect("activate", lambda _a, url: self.open_link(url.get_string()))
        self.add_action(link)
        again = Gio.SimpleAction.new("send-again", GLib.VariantType.new("s"))
        again.connect("activate", lambda _a, tid: self.win.send_again(tid.get_string()))
        self.add_action(again)
        show = Gio.SimpleAction.new("show", None)
        show.connect("activate", lambda *_: self.show_window())
        self.add_action(show)

    def do_startup(self) -> None:
        Adw.Application.do_startup(self)
        # Run from a source tree: find the app icon next to the code
        src_icons = Path(__file__).resolve().parent.parent / "packaging" / "icons"
        if src_icons.is_dir():
            Gtk.IconTheme.get_for_display(Gdk.Display.get_default()).add_search_path(str(src_icons))
        prov = Gtk.CssProvider()
        prov.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), prov,
                                                  Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        self.backend = Backend(self.on_signal)
        self.clipboard = ClipboardService(
            on_copy=lambda who, what: GLib.idle_add(self._on_copied, who, what),
            on_notice=lambda text: GLib.idle_add(self._on_clip_notice, text),
            on_state=lambda: GLib.idle_add(self._on_clip_state),
            on_pair=lambda name, _kind, code: GLib.idle_add(lambda: self.win.ask_pair(name, code) and False),
            on_pair_end=lambda name, why: GLib.idle_add(lambda: self.win.pair_ended(name, why) and False))
        self.win = AwdlWindow(self)
        self._on_clip_state()
        self.clipboard.start()
        self.lock_watch = LockWatch(self.clipboard.pause)
        self.lock_watch.start()
        tray_env = os.environ.get("AURORA_AWDL_TRAY", "auto")
        if tray_env != "0" and (tray_env == "force" or not self._plasma_applet_active()):
            from .tray import Tray
            self.tray = Tray(self)
            if not self.tray.start():
                self.tray = None
        self.refresh()
        self.backend.proxy.connect("notify::g-name-owner", lambda *_: self.refresh())

    def do_shutdown(self) -> None:
        if self.backend is not None:
            self.lock_watch.stop()
            self.clipboard.stop(wait=1.0)
            for tid in list(self.win.sent):
                self.win._forget_sent(tid)
        Adw.Application.do_shutdown(self)

    # ------------------------------------------------------- the clipboard

    def _on_clip_state(self) -> bool:
        self.win.apply_clipboard(self.clipboard.state())
        return False

    def _on_copied(self, who: str, what: str) -> bool:
        """As on a Mac: it is just there. Only the open window says so."""
        if self.win.is_active():
            self.win.toasts.add_toast(Adw.Toast(title=esc(f"Copied on {who or 'your device'}: {what}"), timeout=3))
        return False

    def _on_clip_notice(self, text: str) -> bool:
        if self.win.is_active():
            self.win.toasts.add_toast(Adw.Toast(title=esc(text), timeout=6))
        else:
            n = Gio.Notification.new("Shared Clipboard")
            n.set_body(body_text(text))
            n.set_default_action("app.show")
            self.send_notification("clipboard", n)
        return False

    # ------------------------------------------------------------- the tray

    def tray_state(self) -> dict:
        return getattr(self.win, "state", None) or {}

    def tray_active_transfers(self) -> list[dict]:
        return list(getattr(self.win, "active_transfers", {}).values())

    def tray_peers(self) -> list[dict]:
        return [p for p in self.peers if p.get("resolved")]

    def tray_registered(self) -> None:
        """A panel shows our icon: keep running when the window closes (the icon reopens it)."""
        if not self.tray_held:
            self.tray_held = True
            self.hold()

    def update_tray(self) -> None:
        if self.tray is not None:
            self.tray.rebuild()

    def set_enabled(self, on: bool) -> None:
        self.backend.call("SetEnabled", GLib.Variant("(b)", (on,)), done=self.win._toast_error)

    @staticmethod
    def _plasma_applet_active() -> bool:
        """Return True when the native KDE Plasma 6 system tray popup org.aurora.awdl is enabled."""
        if "KDE" not in os.environ.get("XDG_CURRENT_DESKTOP", "").upper():
            return False
        if not Path("/usr/share/plasma/plasmoids/org.aurora.awdl/metadata.json").is_file():
            return False
        rc = Path.home() / ".config" / "plasma-org.kde.plasma.desktop-appletsrc"
        try:
            return "org.aurora.awdl" in rc.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return False

    def set_receive_mode(self, mode: str, seconds: int = 0) -> None:
        def done(out, err) -> None:
            self.win._toast_error(out, err)
            if err is not None:
                self.win.apply_state(self.win.state)  # the row shows what was chosen, not what holds
        self.backend.call("SetReceiveMode", GLib.Variant("(si)", (mode, seconds)), done=done)

    def quit_tray(self) -> None:
        if self.tray is not None:
            self.tray.stop()
            self.tray = None
        if self.tray_held:
            self.tray_held = False
            self.release()
        if not self.win.get_visible() and not self.background:
            self.quit()

    def refresh(self) -> None:
        if not self.backend.present:
            self._forget_offers()
            self.peers = []
            self.win.apply_peers([])
            self.win.sync_transfers([])
            self.win.apply_state({"available": False, "status": "unavailable",
                                  "detail": no_service()})
            self.update_tray()
            return
        try:
            self.win.apply_state(v_unpack(self.backend.call_sync("GetState")[0]))
            try:
                self.win.apply_trusted([v_unpack(d) for d in self.backend.call_sync("GetTrusted")[0]])
                self.win.apply_contacts(list(self.backend.call_sync("GetContacts")[0]))
            except GLib.Error:
                pass
            if self.win.state.get("enabled"):
                self.peers = [v_unpack(p) for p in self.backend.call_sync("GetPeers")[0]]
                self.win.apply_peers(self.peers)
                offers = [v_unpack(o) for o in self.backend.call_sync("GetOffers")[0]]
                self._forget_offers(keep={o["id"] for o in offers})
                for o in offers:
                    self.on_offer(o)
            else:
                self._forget_offers()
            self.win.sync_transfers([v_unpack(t) for t in self.backend.call_sync("GetTransfers")[0]])
        except GLib.Error as err:
            self.win.apply_state({"available": False, "status": "unavailable", "detail": err.message})
        self.update_tray()

    def _forget_offers(self, keep=frozenset()) -> None:
        """Drop the requests (and their dialogs) that the service no longer has."""
        for oid in [i for i in self.offers if i not in keep]:
            self._offer_closed(oid)

    def _offer_closed(self, oid: str) -> None:
        self.offers.pop(oid, None)
        self.withdraw_notification(f"offer-{oid}")
        dlg = self.dialogs.pop(oid, None)
        if dlg is not None:
            dlg.force_close()

    def do_command_line(self, cmdline) -> int:
        opts = cmdline.get_options_dict().end().unpack()
        args = cmdline.get_arguments()[1:]
        if opts.get("background") and not self.win.get_visible():
            if not self.background:
                self.background = True
                self.hold()
            return 0
        if opts.get("send") or args:
            files = [cmdline.create_file_for_arg(a) for a in args]
            self.win._set_pending([f for f in files if f.get_path()])
        self.show_window()
        if opts.get("send-clipboard"):
            GLib.idle_add(lambda: (self.win._on_send_clipboard(None), False)[1])
        send_to = opts.get("send-to")
        if send_to:
            def _open_for_peer() -> bool:
                for p in self.peers:
                    if p.get("id") == send_to:
                        self.win.pick_and_send(p)
                        return False
                self.win.toasts.add_toast(Adw.Toast(title="That device is no longer nearby", timeout=4))
                return False
            GLib.idle_add(_open_for_peer)
        return 0

    def show_window(self) -> None:
        self.win.present()
        GLib.idle_add(lambda: (self.win.set_focus(None), False)[1])  # not into the name field
        self.win._sync_browse()

    # ----------------------------------------------------------- signals

    def on_signal(self, name: str, params) -> None:
        self._on_signal(name, params)
        self.update_tray()

    def _on_signal(self, name: str, params) -> None:
        if name == "StateChanged":
            st = v_unpack(params.unpack()[0])
            self.win.apply_state(st)
            if not st.get("enabled"):
                self.peers = []
                self.win.apply_peers([])
        elif name == "PeersChanged":
            self.peers = [v_unpack(p) for p in params.unpack()[0]]
            self.win.apply_peers(self.peers)
        elif name == "OfferAdded":
            self.on_offer(v_unpack(params.unpack()[0]))
        elif name == "OfferClosed":
            oid, outcome = params.unpack()
            self._offer_closed(oid)
            if outcome == "expired":
                self.win.toasts.add_toast(Adw.Toast(title="A request timed out", timeout=4))
        elif name == "TransferChanged":
            t = v_unpack(params.unpack()[0])
            before = self.win.transfers.get(str(t.get("id") or ""), {}).get("state")
            self.win.apply_transfer(t)
            if t.get("direction") == "out" and t.get("state") != before and not self.win.is_active():
                self.notify_sent(t)
            if t.get("direction") == "in" and t.get("state") == "done":
                paths = list(t.get("paths") or [])
                tid = str(t.get("id") or "")
                if paths and t.get("trusted") and tid not in self._auto_copied:
                    self._auto_copied.add(tid)
                    self.copy_files_to_clipboard(paths)
                if not self.win.is_active():
                    n = Gio.Notification.new("AWDL")
                    files = t.get("files") or []
                    suffix = " (copied to clipboard)" if (paths and t.get("trusted")) else ""
                    n.set_body(body_text(
                        f"Received {files[0] if len(files) == 1 else f'{len(files)} items'} from {t.get('peer')}{suffix}"
                    ))
                    n.set_default_action("app.show")
                    self.send_notification(f"done-{t['id']}", n)
        elif name == "TrustedChanged":
            self.win.apply_trusted([v_unpack(d) for d in params.unpack()[0]])
        elif name == "HandoffReceived":
            self.on_handoff(v_unpack(params.unpack()[0]))
        elif name == "CopyNearby":
            self.clipboard.hint()

    def notify_sent(self, t: dict) -> None:
        """How it ended, for somebody who went on with something else."""
        tid, peer, files = str(t.get("id") or ""), t.get("peer"), t.get("files") or []
        what = files[0] if len(files) == 1 else f"{len(files)} items"
        text = {"done": f"Sent {what} to {peer}", "declined": f"{peer} declined {what}",
                "failed": f"Couldn’t send {what} to {peer}: {t.get('error') or 'unknown error'}"}.get(t.get("state"))
        if text is None:  # under way, or cancelled here
            return
        n = Gio.Notification.new("AWDL")
        n.set_body(body_text(text))
        n.set_default_action("app.show")
        if tid in self.win.sent:
            n.add_button_with_target("Try Again", "app.send-again", GLib.Variant("s", tid))
        self.send_notification(f"done-{tid}", n)

    def copy_files_to_clipboard(self, paths: list[str]) -> bool:
        """Copy received files (and decoded image pixels for single photos) to the Wayland clipboard."""
        valid = [Path(p).resolve() for p in paths if p and os.path.isfile(p)]
        if not valid:
            return False
        # Through GTK this works only while our window has the focus, which it hardly ever has then
        if self.clipboard.copy_files(valid):
            return True
        uris = [p.as_uri() for p in valid]
        providers = [
            ("text/uri-list", ("\r\n".join(uris) + "\r\n").encode("utf-8")),
            ("x-special/gnome-copied-files", ("copy\n" + "\n".join(uris)).encode("utf-8")),
        ]
        self._clip_serial += 1
        if len(valid) == 1 and valid[0].suffix.lower() in IMAGE_SUFFIXES:
            # Decoding a phone photo and packing it as PNG takes seconds: in a thread, or the window
            # hangs each time one arrives. The file itself can be pasted meanwhile.
            threading.Thread(target=self._decode_for_clipboard, args=(valid[0], providers, self._clip_serial),
                             name="awdl-clip", daemon=True).start()
        return self._set_clipboard(providers)

    def _decode_for_clipboard(self, path: Path, providers: list, serial: int) -> None:
        try:
            if path.stat().st_size > MAX_CLIP_IMAGE:
                return
            images = [("image/png", Gdk.Texture.new_from_filename(str(path)).save_to_png_bytes().get_data())]
            if path.suffix.lower() in (".jpg", ".jpeg"):
                images.append(("image/jpeg", path.read_bytes()))
        except (GLib.Error, OSError):
            return

        def _apply() -> bool:
            # Not if something newer was copied since, here or in another program
            if serial == self._clip_serial and Gdk.Display.get_default().get_clipboard().is_local():
                self._set_clipboard(images + providers)
            return False
        GLib.idle_add(_apply)

    @staticmethod
    def _set_clipboard(providers: list[tuple[str, bytes]]) -> bool:
        disp = Gdk.Display.get_default()
        if disp is None:
            return False
        return disp.get_clipboard().set_content(Gdk.ContentProvider.new_union(
            [Gdk.ContentProvider.new_for_bytes(mime, GLib.Bytes.new(data)) for mime, data in providers]))

    def copy_to_clipboard(self, text: str) -> None:
        """Copy UTF-8 text into the active Wayland/Plasma desktop clipboard."""
        if self.clipboard.copy_text(text):
            return
        self._clip_serial += 1
        try:
            disp = Gdk.Display.get_default()
            if disp is not None:
                disp.get_clipboard().set(text)
        except Exception:
            pass
        for cmd in (
            ["qdbus6", "org.kde.klipper", "/klipper", "setClipboardContents", text],
            ["qdbus", "org.kde.klipper", "/klipper", "setClipboardContents", text],
        ):
            if shutil.which(cmd[0]):
                try:
                    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    break
                except OSError:
                    pass

    def open_link(self, url: str) -> None:
        if not url.startswith(("http://", "https://")):  # the action takes any string from the session bus
            return
        try:
            Gtk.UriLauncher.new(url).launch(self.win, None, None)
        except Exception:
            if shutil.which("xdg-open"):
                subprocess.Popen(["xdg-open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def on_handoff(self, item: dict) -> None:
        """Handle incoming URL/text Handoff in the user's desktop session (clipboard + browser)."""
        kind = str(item.get("kind") or "text")
        value = str(item.get("value") or "")
        sender = str(item.get("sender") or "Nearby device")
        auto_open = bool(item.get("auto_open", False))
        if not value:
            return
        self.copy_to_clipboard(value)
        link = kind == "url" and value.startswith(("http://", "https://"))
        if link and auto_open:
            self.open_link(value)
            msg = f"Opened & copied link from {sender}"
        else:
            msg = f"Copied {'link' if link else 'text'} from {sender}"
        toast = Adw.Toast(title=esc(msg), timeout=4)
        if link and not auto_open:
            toast.set_button_label("Open")
            toast.set_timeout(10)
            toast.connect("button-clicked", lambda *_: self.open_link(value))
        self.win.toasts.add_toast(toast)
        if not self.win.is_active():
            n = Gio.Notification.new("AWDL Handoff")
            n.set_body(body_text(f"{msg}: {value[:100]}"))
            n.set_default_action("app.show")
            if link and not auto_open:
                n.add_button_with_target("Open", "app.open-link", GLib.Variant("s", value))
            self.send_notification(f"handoff-{int(time.time() * 1000)}", n)

    def on_offer(self, o: dict) -> None:
        if o["id"] in self.offers:
            return
        self.offers[o["id"]] = o
        what = describe_files(o.get("files") or [])
        sender = o.get("sender") or "Someone nearby"
        heading = f"“{sender}” would like to share {what}"
        names = ", ".join(f.get("name", "") for f in (o.get("files") or [])[:4])
        if self.win.get_visible():
            dlg = Adw.AlertDialog(heading=heading, body=names or None)
            dlg.add_response("decline", "Decline")
            dlg.add_response("accept", "Accept")
            if not o.get("trusted"):
                dlg.add_response("trust", "Accept & Trust")
                dlg.set_response_appearance("trust", Adw.ResponseAppearance.SUGGESTED)
                dlg.set_default_response("trust")
            else:
                dlg.set_response_appearance("accept", Adw.ResponseAppearance.SUGGESTED)
                dlg.set_default_response("accept")
            dlg.set_close_response("decline")
            icon = o.get("icon")
            if icon:
                try:
                    tex = Gdk.Texture.new_from_bytes(GLib.Bytes.new(bytes(icon)))
                    pic = Gtk.Picture.new_for_paintable(tex)
                    pic.set_size_request(-1, 160)
                    pic.set_content_fit(Gtk.ContentFit.CONTAIN)
                    dlg.set_extra_child(pic)
                except GLib.Error:
                    pass
            dlg.connect("response", lambda _d, resp, oid=o["id"]: self.answer(
                oid, resp in ("accept", "trust"), from_dialog=True, trust=(resp == "trust")))
            self.dialogs[o["id"]] = dlg
            dlg.present(self.win)
        n = Gio.Notification.new("AWDL")
        n.set_body(body_text(heading))
        n.set_priority(Gio.NotificationPriority.URGENT)
        n.add_button_with_target("Decline", "app.decline", GLib.Variant("s", o["id"]))
        n.add_button_with_target("Accept", "app.accept", GLib.Variant("s", o["id"]))
        n.set_default_action("app.show")
        self.send_notification(f"offer-{o['id']}", n)

    def answer(self, oid: str, accept: bool, from_dialog: bool = False, trust: bool = False) -> None:
        """Answer from the dialog, a notification button or the tray menu."""
        self.withdraw_notification(f"offer-{oid}")
        if oid in self.offers:
            self.offers.pop(oid, None)
            if trust and accept:
                self.backend.call("AnswerAndTrust", GLib.Variant("(sbb)", (oid, True, True)),
                                  done=self.win._toast_error)
            else:
                self.backend.call("Answer", GLib.Variant("(sb)", (oid, accept)), done=self.win._toast_error)
        # Only after the offer is gone: closing the dialog emits its close response ("decline"),
        # which comes back here and must find nothing left to answer
        dlg = self.dialogs.pop(oid, None)
        if dlg is not None and not from_dialog:
            dlg.force_close()
        self.update_tray()

    # ------------------------------------------------------------- helpers

    def open_uri(self, f: Gio.File) -> None:
        Gtk.FileLauncher.new(f).launch(self.win, None, None)

    def show_in_folder(self, path: str) -> None:
        Gtk.FileLauncher.new(Gio.File.new_for_path(path)).open_containing_folder(self.win, None, None)


def main(argv: Optional[list[str]] = None) -> int:
    app = AwdlApp()
    return app.run(argv if argv is not None else sys.argv)


if __name__ == "__main__":
    sys.exit(main())
