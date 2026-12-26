# SPDX-License-Identifier: GPL-2.0-only
"""The AWDL icon in the panel, next to Wi-Fi and Bluetooth.

A StatusNotifierItem with a com.canonical.dbusmenu menu, both over GDBus, so it needs nothing
beyond what the window already uses. Plasma's system tray and Waybar's tray (Omarchy, Hyprland)
show it natively; GNOME shows it with the AppIndicator extension (Ubuntu and some Fedora spins
ship it on). Click: open the window. Menu: AWDL on/off, who may send, the requests waiting for an
answer (Accept / Decline), Open, Quit.

The item lives in the background instance of the app (`aurora-awdl-gtk --background`, the
autostart entry), so it is there whenever the session is.
"""

from __future__ import annotations

import logging
import math
import os
from pathlib import Path
from typing import Callable, Optional

from gi.repository import Gio, GLib

from .names import time_limit

LOG = logging.getLogger("aurora-awdl.tray")

ITEM_PATH = "/StatusNotifierItem"
MENU_PATH = "/MenuBar"
WATCHER = "org.kde.StatusNotifierWatcher"
WATCHER_PATH = "/StatusNotifierWatcher"

ICON_ON = "org.aurora.Awdl-symbolic"
ICON_OFF = "org.aurora.Awdl-off-symbolic"
ICON_ATTENTION = "org.aurora.Awdl-attention-symbolic"

ITEM_XML = """
<node>
  <interface name="org.kde.StatusNotifierItem">
    <property name="Category" type="s" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Title" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="WindowId" type="i" access="read"/>
    <property name="IconName" type="s" access="read"/>
    <property name="IconPixmap" type="a(iiay)" access="read"/>
    <property name="IconThemePath" type="s" access="read"/>
    <property name="AttentionIconName" type="s" access="read"/>
    <property name="AttentionIconPixmap" type="a(iiay)" access="read"/>
    <property name="OverlayIconName" type="s" access="read"/>
    <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
    <property name="ItemIsMenu" type="b" access="read"/>
    <property name="Menu" type="o" access="read"/>
    <method name="Activate"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
    <method name="SecondaryActivate"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
    <method name="ContextMenu"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
    <method name="Scroll"><arg name="delta" type="i" direction="in"/><arg name="orientation" type="s" direction="in"/></method>
    <signal name="NewTitle"/>
    <signal name="NewIcon"/>
    <signal name="NewAttentionIcon"/>
    <signal name="NewToolTip"/>
    <signal name="NewStatus"><arg name="status" type="s"/></signal>
  </interface>
</node>
"""

MENU_XML = """
<node>
  <interface name="com.canonical.dbusmenu">
    <property name="Version" type="u" access="read"/>
    <property name="TextDirection" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconThemePath" type="as" access="read"/>
    <method name="GetLayout">
      <arg name="parentId" type="i" direction="in"/><arg name="recursionDepth" type="i" direction="in"/>
      <arg name="propertyNames" type="as" direction="in"/>
      <arg name="revision" type="u" direction="out"/><arg name="layout" type="(ia{sv}av)" direction="out"/>
    </method>
    <method name="GetGroupProperties">
      <arg name="ids" type="ai" direction="in"/><arg name="propertyNames" type="as" direction="in"/>
      <arg name="properties" type="a(ia{sv})" direction="out"/>
    </method>
    <method name="GetProperty">
      <arg name="id" type="i" direction="in"/><arg name="name" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="Event">
      <arg name="id" type="i" direction="in"/><arg name="eventId" type="s" direction="in"/>
      <arg name="data" type="v" direction="in"/><arg name="timestamp" type="u" direction="in"/>
    </method>
    <method name="EventGroup">
      <arg name="events" type="a(isvu)" direction="in"/><arg name="idErrors" type="ai" direction="out"/>
    </method>
    <method name="AboutToShow">
      <arg name="id" type="i" direction="in"/><arg name="needUpdate" type="b" direction="out"/>
    </method>
    <method name="AboutToShowGroup">
      <arg name="ids" type="ai" direction="in"/>
      <arg name="updatesNeeded" type="ai" direction="out"/><arg name="idErrors" type="ai" direction="out"/>
    </method>
    <signal name="ItemsPropertiesUpdated">
      <arg name="updatedProps" type="a(ia{sv})"/><arg name="removedProps" type="a(ias)"/>
    </signal>
    <signal name="LayoutUpdated"><arg name="revision" type="u"/><arg name="parent" type="i"/></signal>
    <signal name="ItemActivationRequested"><arg name="id" type="i"/><arg name="timestamp" type="u"/></signal>
  </interface>
</node>
"""


def plain(text: str) -> str:
    """A menu label from outside text: dbusmenu reads "_" as a mnemonic marker."""
    return text.replace("_", "__")


_PIXMAP_CACHE: dict[tuple[str, int], bytes] = {}


def render_status_icon_argb(visual: str, size: int = 32) -> bytes:
    """Render a crisp anti-aliased ARGB32 network-byte-order status icon for StatusNotifierItem."""
    key = (visual, size)
    cached = _PIXMAP_CACHE.get(key)
    if cached is not None:
        return cached

    palettes = {
        "off": ((150, 156, 165, 110), (150, 156, 165, 110), (150, 156, 165, 110)),
        "on": ((236, 239, 244, 240), (236, 239, 244, 240), (236, 239, 244, 240)),
        "everyone": ((96, 165, 250, 255), (96, 165, 250, 255), (96, 165, 250, 255)),
        "contacts": ((52, 211, 153, 255), (52, 211, 153, 255), (52, 211, 153, 255)),
        "transfer": ((96, 165, 250, 255), (52, 211, 153, 255), (96, 165, 250, 255)),
        "attention": ((236, 239, 244, 250), (236, 239, 244, 250), (236, 239, 244, 250)),
    }
    outer_col, inner_col, dot_col = palettes.get(visual, palettes["on"])
    buf = bytearray(size * size * 4)

    def _blend(px: int, py: int, r: int, g: int, b: int, a: float) -> None:
        if a <= 0.0 or px < 0 or py < 0 or px >= size or py >= size:
            return
        ia = min(255, int(round(a)))
        off = (py * size + px) * 4
        oa = buf[off]
        if oa == 0:
            buf[off] = ia
            buf[off + 1] = r
            buf[off + 2] = g
            buf[off + 3] = b
            return
        sa = ia / 255.0
        da = oa / 255.0
        out_a = sa + da * (1.0 - sa)
        if out_a <= 0:
            return
        buf[off] = min(255, int(round(out_a * 255.0)))
        buf[off + 1] = min(255, int(round((r * sa + buf[off + 1] * da * (1.0 - sa)) / out_a)))
        buf[off + 2] = min(255, int(round((g * sa + buf[off + 2] * da * (1.0 - sa)) / out_a)))
        buf[off + 3] = min(255, int(round((b * sa + buf[off + 3] * da * (1.0 - sa)) / out_a)))

    cx = size * 0.5
    cy = size * 0.56
    r_out = size * 0.36
    r_in = size * 0.21
    half_w = max(1.1, size * 0.052)
    dot_cy = cy + size * 0.05
    dot_r = size * 0.085
    p1 = size * 0.18
    p2 = size * 0.82
    badge_cx, badge_cy, badge_r = size * 0.78, size * 0.22, size * 0.15

    for y in range(size):
        fy = y + 0.5
        for x in range(size):
            fx = x + 0.5
            dx = fx - cx
            dy = fy - cy
            dist = math.hypot(dx, dy)
            ang = math.atan2(dy, dx)
            # Top arc: -155 deg to -25 deg
            if -2.72 <= ang <= -0.42:
                d_out = abs(dist - r_out)
                if d_out < half_w + 1.0:
                    cov = max(0.0, min(1.0, half_w + 0.5 - d_out))
                    _blend(x, y, outer_col[0], outer_col[1], outer_col[2], outer_col[3] * cov)
                d_in = abs(dist - r_in)
                if d_in < half_w + 1.0:
                    cov = max(0.0, min(1.0, half_w + 0.5 - d_in))
                    _blend(x, y, inner_col[0], inner_col[1], inner_col[2], inner_col[3] * cov)
            d_dot = math.hypot(fx - cx, fy - dot_cy)
            if d_dot < dot_r + 1.0:
                cov = max(0.0, min(1.0, dot_r + 0.5 - d_dot))
                _blend(x, y, dot_col[0], dot_col[1], dot_col[2], dot_col[3] * cov)
            if visual == "off":
                # Diagonal slash from (p1, p1) to (p2, p2)
                if p1 - 1.5 <= fx <= p2 + 1.5 and p1 - 1.5 <= fy <= p2 + 1.5:
                    d_line = abs(fx - fy) / math.sqrt(2.0)
                    if d_line < half_w + 1.0:
                        cov = max(0.0, min(1.0, half_w + 0.5 - d_line))
                        _blend(x, y, 200, 204, 210, 195 * cov)
            elif visual == "attention":
                d_b = math.hypot(fx - badge_cx, fy - badge_cy)
                if d_b < badge_r + 1.0:
                    cov = max(0.0, min(1.0, badge_r + 0.5 - d_b))
                    _blend(x, y, 245, 158, 11, 255 * cov)

    raw = bytes(buf)
    _PIXMAP_CACHE[key] = raw
    return raw


class MenuItem:
    def __init__(self, label: str = "", action: Optional[Callable[[], None]] = None, *,
                 separator: bool = False, check: Optional[bool] = None, enabled: bool = True,
                 icon: str = "", about: str = "") -> None:
        self.label, self.action, self.separator = label, action, separator
        self.check, self.enabled, self.icon = check, enabled, icon
        self.about = about  # what the action acts on, where the label does not tell

    def same_as(self, other: "MenuItem") -> bool:
        return all(getattr(self, k) == getattr(other, k)
                   for k in ("label", "separator", "check", "enabled", "icon", "about"))

    def props(self) -> dict:
        if self.separator:
            return {"type": GLib.Variant("s", "separator")}
        p = {"label": GLib.Variant("s", self.label), "enabled": GLib.Variant("b", self.enabled)}
        if self.check is not None:
            p["toggle-type"] = GLib.Variant("s", "checkmark")
            p["toggle-state"] = GLib.Variant("i", 1 if self.check else 0)
        if self.icon:
            p["icon-name"] = GLib.Variant("s", self.icon)
        return p


class Tray:
    """The panel icon. `app` gives: state (dict), offers (dict id -> offer), show_window(),
    set_enabled(bool), set_receive_mode(str, seconds), answer(id, bool), quit()."""

    def __init__(self, app) -> None:
        self.app = app
        self.conn: Optional[Gio.DBusConnection] = None
        self.items: list[MenuItem] = []
        self.first_id = 1  # the menu ID of items[0]
        self._told: Optional[tuple] = None  # the _status() the panel last heard of
        self.revision = 1
        self.registered = False
        self.icon_dir = ""
        src = Path(__file__).resolve().parent.parent / "packaging" / "icons"
        if (src / f"{ICON_ON}.svg").is_file():
            self.icon_dir = str(src)  # running from a checkout
        self._ids: list[int] = []
        self._watch = 0
        self.name = f"org.kde.StatusNotifierItem-{os.getpid()}-1"

    # -------------------------------------------------------------- setup

    def start(self) -> bool:
        try:
            self.conn = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        except GLib.Error as err:
            LOG.info("No session bus for the tray icon: %s", err.message)
            return False
        item = Gio.DBusNodeInfo.new_for_xml(ITEM_XML).interfaces[0]
        menu = Gio.DBusNodeInfo.new_for_xml(MENU_XML).interfaces[0]
        self._ids.append(self.conn.register_object(ITEM_PATH, item, self._item_call, self._item_prop, None))
        self._ids.append(self.conn.register_object(MENU_PATH, menu, self._menu_call, self._menu_prop, None))
        Gio.bus_own_name_on_connection(self.conn, self.name, Gio.BusNameOwnerFlags.NONE, None, None)
        # Register now and again whenever a tray host (re)starts: a Plasma or Waybar restart
        self._watch = Gio.bus_watch_name_on_connection(self.conn, WATCHER, Gio.BusNameWatcherFlags.NONE,
                                                       self._watcher_up, self._watcher_down)
        self.rebuild()
        return True

    def stop(self) -> None:
        if self.conn is None:
            return
        if self._watch:
            Gio.bus_unwatch_name(self._watch)
        for i in self._ids:
            self.conn.unregister_object(i)
        self._ids, self.conn = [], None

    def _watcher_up(self, conn, _name, _owner) -> None:
        conn.call(WATCHER, WATCHER_PATH, WATCHER, "RegisterStatusNotifierItem",
                  GLib.Variant("(s)", (self.name,)), None, Gio.DBusCallFlags.NONE, 5000, None,
                  self._registered, None)

    def _registered(self, conn, res, _u) -> None:
        try:
            conn.call_finish(res)
            self.registered = True
            LOG.info("Tray icon registered")
            self.app.tray_registered()
        except GLib.Error as err:
            LOG.info("Tray host refused the icon: %s", err.message)

    def _watcher_down(self, _conn, _name) -> None:
        self.registered = False

    # -------------------------------------------------------------- state

    def _status(self) -> tuple[str, str, str, str]:
        """(Status, IconName, visual_key, tooltip line) from the service state."""
        st = self.app.tray_state()
        if self.app.offers:
            n = len(self.app.offers)
            return "NeedsAttention", ICON_ATTENTION, "attention", f"{n} request{'s' if n > 1 else ''} waiting"
        if not st.get("available", True) or st.get("status") in ("unavailable", "error"):
            return "Active", ICON_OFF, "off", st.get("detail") or "Not available"
        if not st.get("enabled"):
            return "Active", ICON_OFF, "off", "Starting…" if st.get("status") == "starting" else "Off"
        active_xfers = self.app.tray_active_transfers() if hasattr(self.app, "tray_active_transfers") else []
        if active_xfers:
            dirs = {t.get("direction") for t in active_xfers}
            if "in" in dirs and "out" in dirs:
                return "Active", ICON_ON, "transfer", "Sending & Receiving"
            return "Active", ICON_ON, "transfer", "Receiving…" if "in" in dirs else "Sending…"
        mode = str(st.get("receive_mode") or ("everyone" if st.get("discoverable", st.get("receiving")) else "off"))
        if mode == "contacts":
            return "Active", ICON_ON, "contacts", f"On · Known Devices ({st.get('trusted_count', 0)})"
        if mode == "everyone":
            return "Active", ICON_ON, "everyone", f"On · Everyone {time_limit(st)}".rstrip()
        return "Active", ICON_ON, "on", "On · Receiving Off"

    def rebuild(self) -> None:
        """Rebuild the menu and icon from the app's state; call after every change. The panel hears
        of it only if something it shows is different: a transfer reports progress four times a
        second, and an open menu that is replaced that often cannot be used."""
        st = self.app.tray_state()
        on = bool(st.get("enabled"))
        wanted = bool(st.get("wanted", on))
        usable = (st.get("available", True) and st.get("status") not in ("unavailable",)) or wanted
        mode = str(st.get("receive_mode") or ("everyone" if st.get("discoverable", st.get("receiving")) else "off"))
        limited = bool(time_limit(st))
        set_mode = self.app.set_receive_mode
        items = [MenuItem("Open AWDL", self.app.show_window),
                 MenuItem(separator=True),
                 MenuItem("AWDL", lambda: self.app.set_enabled(not wanted), check=wanted, enabled=bool(usable))]
        items += [
            MenuItem("Receiving: Off", lambda: set_mode("off"), check=(mode == "off"), enabled=on),
            MenuItem("Receiving: Known Devices Only", lambda: set_mode("contacts"), check=(mode == "contacts"), enabled=on),
            MenuItem("Receiving: Everyone for 10 Minutes", lambda: set_mode("everyone", 600),
                     check=(mode == "everyone" and limited), enabled=on),
            MenuItem("Receiving: Everyone", lambda: set_mode("everyone"),
                     check=(mode == "everyone" and not limited), enabled=on),
        ]
        offers = list(self.app.offers.values())
        if offers:
            items.append(MenuItem(separator=True))
            for o in offers[:5]:
                sender = o.get("sender") or "Someone nearby"
                files = o.get("files") or []
                what = files[0].get("name", "a file") if len(files) == 1 else f"{len(files)} items"
                items.append(MenuItem(plain(f"{sender}: {what}"), None, enabled=False))
                items.append(MenuItem("Accept", lambda oid=o["id"]: self.app.answer(oid, True), about=o["id"]))
                items.append(MenuItem("Decline", lambda oid=o["id"]: self.app.answer(oid, False), about=o["id"]))
        peers = self.app.tray_peers() if on else []
        if peers:
            items.append(MenuItem(separator=True))
            names = ", ".join(p.get("name") or "?" for p in peers[:3])
            more = f" and {len(peers) - 3} more" if len(peers) > 3 else ""
            items.append(MenuItem(plain(f"Nearby: {names}{more}"), self.app.show_window))
        items += [MenuItem(separator=True), MenuItem("Quit", self.app.quit_tray)]
        same = len(items) == len(self.items) and all(a.same_as(b) for a, b in zip(items, self.items))
        if not same:
            # New IDs for a new menu: a click on the menu as it was a moment ago then does nothing,
            # instead of hitting what has moved there (Accept of somebody else's request)
            self.first_id += len(self.items)
            self.items = items
            self.revision += 1
        status = self._status()
        news, self._told = status != self._told, status
        if self.conn is None:
            return
        if not same:
            self._emit_menu("LayoutUpdated", GLib.Variant("(ui)", (self.revision, 0)))
        if news:
            for sig in ("NewIcon", "NewAttentionIcon", "NewToolTip"):
                self._emit_item(sig, None)
            self._emit_item("NewStatus", GLib.Variant("(s)", (status[0],)))

    def _item(self, menu_id: int) -> Optional[MenuItem]:
        i = menu_id - self.first_id
        return self.items[i] if 0 <= i < len(self.items) else None

    def _emit_item(self, name: str, params) -> None:
        try:
            self.conn.emit_signal(None, ITEM_PATH, "org.kde.StatusNotifierItem", name, params)
        except GLib.Error as err:
            LOG.debug("tray signal %s: %s", name, err.message)

    def _emit_menu(self, name: str, params) -> None:
        try:
            self.conn.emit_signal(None, MENU_PATH, "com.canonical.dbusmenu", name, params)
        except GLib.Error as err:
            LOG.debug("menu signal %s: %s", name, err.message)

    # --------------------------------------------------------- the item

    def _item_prop(self, _c, _s, _p, _i, name):
        status, icon, visual, tip = self._status()
        pix = [(32, 32, render_status_icon_argb(visual, 32))]
        att_pix = [(32, 32, render_status_icon_argb("attention", 32))]
        v = {
            "Category": GLib.Variant("s", "Communications"),
            "Id": GLib.Variant("s", "aurora-awdl"),
            "Title": GLib.Variant("s", "AWDL"),
            "Status": GLib.Variant("s", status),
            "WindowId": GLib.Variant("i", 0),
            "IconName": GLib.Variant("s", ""),
            "IconPixmap": GLib.Variant("a(iiay)", pix),
            "IconThemePath": GLib.Variant("s", self.icon_dir),
            "AttentionIconName": GLib.Variant("s", ""),
            "AttentionIconPixmap": GLib.Variant("a(iiay)", att_pix),
            "OverlayIconName": GLib.Variant("s", ""),
            "ToolTip": GLib.Variant("(sa(iiay)ss)", (icon, [], "AWDL", tip)),
            "ItemIsMenu": GLib.Variant("b", False),
            "Menu": GLib.Variant("o", MENU_PATH),
        }
        return v.get(name)

    def _item_call(self, _c, _s, _p, _i, method, params, inv) -> None:
        if method in ("Activate", "SecondaryActivate"):
            GLib.idle_add(lambda: (self.app.show_window(), False)[1])
        inv.return_value(None)

    # --------------------------------------------------------- the menu

    def _layout(self, depth: int):
        children = []
        if depth != 0:
            for i, it in enumerate(self.items, start=self.first_id):
                children.append(GLib.Variant("(ia{sv}av)", (i, it.props(), [])))
        root = {"children-display": GLib.Variant("s", "submenu")}
        return (0, root, children)

    def _menu_prop(self, _c, _s, _p, _i, name):
        return {
            "Version": GLib.Variant("u", 3),
            "TextDirection": GLib.Variant("s", "ltr"),
            "Status": GLib.Variant("s", "normal"),
            "IconThemePath": GLib.Variant("as", [self.icon_dir] if self.icon_dir else []),
        }.get(name)

    def _menu_call(self, _c, _s, _p, _i, method, params, inv) -> None:
        if method == "GetLayout":
            parent, depth, _names = params.unpack()
            if parent == 0:
                layout = self._layout(depth)
            elif self._item(parent) is not None:
                layout = (parent, self._item(parent).props(), [])
            else:
                inv.return_dbus_error("com.canonical.dbusmenu.Error.UnknownId", f"no item {parent}")
                return
            inv.return_value(GLib.Variant("(u(ia{sv}av))", (self.revision, layout)))
        elif method == "GetGroupProperties":
            ids, _names = params.unpack()
            ids = ids or list(range(self.first_id, self.first_id + len(self.items)))
            out = [(i, self._item(i).props()) for i in ids if self._item(i) is not None]
            inv.return_value(GLib.Variant("(a(ia{sv}))", (out,)))
        elif method == "GetProperty":
            i, name = params.unpack()
            props = self._item(i).props() if self._item(i) is not None else {}
            if name not in props:
                inv.return_dbus_error("com.canonical.dbusmenu.Error.UnknownProperty", name)
                return
            inv.return_value(GLib.Variant("(v)", (props[name],)))
        elif method == "Event":
            i, event, _data, _ts = params.unpack()
            self._event(i, event)
            inv.return_value(None)
        elif method == "EventGroup":
            (events,) = params.unpack()
            bad = []
            for i, event, _data, _ts in events:
                if not self._event(i, event):
                    bad.append(i)
            inv.return_value(GLib.Variant("(ai)", (bad,)))
        elif method == "AboutToShow":
            inv.return_value(GLib.Variant("(b)", (False,)))
        elif method == "AboutToShowGroup":
            inv.return_value(GLib.Variant("(aiai)", ([], [])))
        else:
            inv.return_dbus_error("org.freedesktop.DBus.Error.UnknownMethod", method)

    def _event(self, i: int, event: str) -> bool:
        it = self._item(i)
        if it is None:
            return False
        if event == "clicked" and it.action is not None and it.enabled:
            GLib.idle_add(lambda: (it.action(), False)[1])
        return True
