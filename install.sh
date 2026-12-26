#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Install (or remove) aurora-awdl: the AWDL service, the window and the panel icon.
#
#   curl -fsSL https://raw.githubusercontent.com/m0d16l14n1/aurora-awdl/main/install.sh | sudo bash
#   curl -fsSL https://raw.githubusercontent.com/m0d16l14n1/aurora-awdl/main/install.sh | sudo bash -s -- --uninstall
#
# From a checkout: sudo ./install.sh [--uninstall [--purge]] [--no-deps]
# Works on Arch Linux ARM / Omarchy (pacman), Debian (apt) and Fedora (dnf). NixOS: not this way.
set -euo pipefail

REPO=https://github.com/m0d16l14n1/aurora-awdl
LIB=/usr/lib/aurora-awdl
ACTION=install PURGE=no DEPS=yes
for a in "$@"; do
  case "$a" in
    --uninstall) ACTION=uninstall ;;
    --purge) PURGE=yes ;;
    --no-deps) DEPS=no ;;
    -h|--help) sed -n '3,9p' "$0" 2>/dev/null || true; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33mwarning: %s\033[0m\n' "$*" >&2; }
[ "$(id -u)" = 0 ] || { echo "run it as root (sudo)" >&2; exit 1; }
[ -e /etc/NIXOS ] && { echo "NixOS: install aurora-awdl through Nix (a package is planned), not this script" >&2; exit 1; }

# The desktop user: the one who ran sudo
USER_NAME=${SUDO_USER:-}
[ "$USER_NAME" = root ] && USER_NAME=
USER_UID=$([ -n "$USER_NAME" ] && id -u "$USER_NAME" || true)
as_user() {  # systemctl --user and friends for the desktop user, if there is one with a session
  [ -n "$USER_UID" ] && [ -d "/run/user/$USER_UID" ] || return 0
  sudo -u "$USER_NAME" XDG_RUNTIME_DIR="/run/user/$USER_UID" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$USER_UID/bus" "$@" 2>/dev/null || true
}
have_systemd() { [ -d /run/systemd/system ]; }

FILES=(
  /usr/bin/aurora-awdl /usr/bin/aurora-awdld /usr/bin/aurora-awdl-gtk /usr/bin/aurora-awdl-applet-ctl
  /usr/lib/systemd/system/aurora-awdld.service
  /etc/systemd/system/aurora-awdld.service.d/10-installer.conf
  /usr/lib/systemd/user/aurora-awdl.service
  /usr/share/dbus-1/system.d/org.aurora.Awdl1.conf
  /usr/share/dbus-1/system-services/org.aurora.Awdl1.service
  /usr/share/polkit-1/actions/org.aurora.awdl.policy
  /usr/share/applications/org.aurora.Awdl.desktop
  /etc/xdg/autostart/org.aurora.Awdl-autostart.desktop
  /usr/share/kio/servicemenus/awdl-servicemenu.desktop
  /usr/share/nautilus-python/extensions/aurora-awdl.py
  /usr/share/nemo/actions/aurora-awdl.nemo_action
  /usr/share/Thunar/sendto/aurora-awdl.desktop
  /usr/share/icons/hicolor/scalable/apps/org.aurora.Awdl.svg
  /usr/share/icons/hicolor/symbolic/apps/org.aurora.Awdl-symbolic.svg
  /usr/share/icons/hicolor/symbolic/apps/org.aurora.Awdl-off-symbolic.svg
  /usr/share/icons/hicolor/symbolic/apps/org.aurora.Awdl-attention-symbolic.svg
  /etc/udev/rules.d/80-centauri-awdl.rules
  /etc/modprobe.d/aurora-awdl.conf
)

refresh_caches() {
  command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor || true
  command -v update-desktop-database >/dev/null && update-desktop-database -q /usr/share/applications || true
  command -v udevadm >/dev/null && udevadm control --reload 2>/dev/null || true
  if have_systemd; then
    systemctl daemon-reload
    systemctl reload dbus 2>/dev/null || systemctl reload dbus-broker 2>/dev/null || true
  fi
}

if [ "$ACTION" = uninstall ]; then
  say "Removing aurora-awdl"
  pkill -f 'aurora_awdl.gtk_app' 2>/dev/null || true
  have_systemd && systemctl disable --now aurora-awdld.service 2>/dev/null || true
  as_user systemctl --user disable --now aurora-awdl.service
  rm -f "${FILES[@]}"
  rm -rf /usr/share/plasma/plasmoids/org.aurora.awdl
  rmdir -p --ignore-fail-on-non-empty /usr/share/nautilus-python/extensions /usr/share/nemo/actions \
    /usr/share/Thunar/sendto 2>/dev/null || true
  rmdir /etc/systemd/system/aurora-awdld.service.d 2>/dev/null || true
  rm -rf "$LIB"
  [ "$PURGE" = yes ] && rm -rf /var/lib/aurora-awdl
  refresh_caches
  say "Done.$([ "$PURGE" = yes ] || echo " Settings kept in /var/lib/aurora-awdl (--purge removes them).")"
  exit 0
fi

# ---------------------------------------------------------------- dependencies
if [ "$DEPS" = yes ]; then
  say "Installing dependencies"
  if command -v pacman >/dev/null; then
    pacman -S --needed --noconfirm python python-gobject gtk4 libadwaita iproute2 openssl bluez-utils polkit fuse3 \
      || warn "pacman could not install everything"
  elif command -v apt-get >/dev/null; then
    apt-get update -qq || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 python3-gi gir1.2-gtk-4.0 \
      gir1.2-adw-1 iproute2 openssl bluez polkitd fuse3 || warn "apt-get could not install everything"
  elif command -v dnf >/dev/null; then
    dnf install -y python3 python3-gobject gtk4 libadwaita iproute openssl bluez polkit fuse3 \
      || warn "dnf could not install everything"
  else
    warn "unknown package manager: install Python 3 with PyGObject, GTK 4, libadwaita, iproute2, openssl, BlueZ, fuse3"
  fi
  # HTTP/3 for faster transfers. On its own: where there is no such package, the rest must still go in
  if ! python3 -c 'import aioquic' 2>/dev/null; then
    { command -v pacman >/dev/null && pacman -S --needed --noconfirm python-aioquic; } \
      || { command -v apt-get >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y python3-aioquic; } \
      || { command -v dnf >/dev/null && dnf install -y python3-aioquic; } \
      || warn "no HTTP/3 (aioquic): files go over HTTPS"
  fi
fi
python3 -c 'import gi; gi.require_version("Gtk", "4.0"); gi.require_version("Adw", "1")
from gi.repository import Gtk, Adw' 2>/dev/null || warn "PyGObject with GTK 4 + libadwaita not found: the window will not start"

# ---------------------------------------------------------------- the source
SRC=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)
if [ -z "$SRC" ] || [ ! -f "$SRC/aurora_awdl/daemon.py" ]; then
  say "Downloading $REPO"
  TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
  curl -fsSL "$REPO/archive/refs/heads/main.tar.gz" | tar -xz -C "$TMP"
  SRC=$(echo "$TMP"/aurora-awdl-*)
fi
P=$SRC/packaging

say "Installing into $LIB"
rm -rf "$LIB"; install -d "$LIB"
cp -r "$SRC/aurora_awdl" "$LIB/"
PY_TAG=$(python3 -c 'import sys; print(f"site-cp{sys.version_info.major}{sys.version_info.minor}")' 2>/dev/null || echo "")
VENDOR_SRC=""
for cand in "$SRC/vendor" "$SRC/../out/pyvendor-quic/$PY_TAG"; do
  if [ -n "$PY_TAG" ] && [ -d "$cand/aioquic" ]; then
    VENDOR_SRC="$cand"
    break
  fi
done
if [ -n "$VENDOR_SRC" ]; then
  say "Installing vendored HTTP/3 (QUIC) runtime from $VENDOR_SRC"
  cp -r "$VENDOR_SRC" "$LIB/vendor"
fi
find "$LIB" -name '__pycache__' -prune -exec rm -rf {} + ; find "$LIB" -name '._*' -delete
chmod -R a+rX "$LIB"
for pair in aurora-awdl:cli aurora-awdld:daemon aurora-awdl-gtk:gtk_app aurora-awdl-applet-ctl:applet_ctl; do
  printf '#!/bin/sh\nexec env PYTHONPATH=%s:%s/vendor${PYTHONPATH:+:$PYTHONPATH} python3 -m aurora_awdl.%s "$@"\n' \
    "$LIB" "$LIB" "${pair#*:}" > "/usr/bin/${pair%%:*}"
  chmod 755 "/usr/bin/${pair%%:*}"
done

install -Dm644 "$P/systemd/aurora-awdld.service" /usr/lib/systemd/system/aurora-awdld.service
install -Dm644 "$P/aurora-awdl.service" /usr/lib/systemd/user/aurora-awdl.service
install -Dm644 "$P/dbus/org.aurora.Awdl1.conf" /usr/share/dbus-1/system.d/org.aurora.Awdl1.conf
install -Dm644 "$P/dbus/org.aurora.Awdl1.service" /usr/share/dbus-1/system-services/org.aurora.Awdl1.service
install -Dm644 "$P/polkit/org.aurora.awdl.policy" /usr/share/polkit-1/actions/org.aurora.awdl.policy
install -Dm644 "$P/desktop/org.aurora.Awdl.desktop" /usr/share/applications/org.aurora.Awdl.desktop
install -Dm644 "$P/desktop/org.aurora.Awdl-autostart.desktop" /etc/xdg/autostart/org.aurora.Awdl-autostart.desktop
# "Send with AWDL" in file managers: Dolphin, Nautilus (with nautilus-python), Nemo and Thunar
install -Dm644 "$P/file-managers/dolphin.desktop" /usr/share/kio/servicemenus/awdl-servicemenu.desktop
install -Dm644 "$P/file-managers/nautilus.py" /usr/share/nautilus-python/extensions/aurora-awdl.py
install -Dm644 "$P/file-managers/nemo.nemo_action" /usr/share/nemo/actions/aurora-awdl.nemo_action
install -Dm644 "$P/file-managers/thunar.desktop" /usr/share/Thunar/sendto/aurora-awdl.desktop
install -Dm644 "$P/icons/org.aurora.Awdl.svg" /usr/share/icons/hicolor/scalable/apps/org.aurora.Awdl.svg
for i in "$P"/icons/*-symbolic.svg; do
  install -Dm644 "$i" "/usr/share/icons/hicolor/symbolic/apps/$(basename "$i")"
done
install -Dm644 "$P/80-centauri-awdl.rules" /etc/udev/rules.d/80-centauri-awdl.rules
# The driver makes awdl0 only when asked to; the rule above keeps NetworkManager from using it
printf '%s\n' "# written by aurora-awdl's install.sh: the Wi-Fi driver makes the AWDL interface awdl0" \
  'options apple_centauri awdl_enable=1' > /etc/modprobe.d/aurora-awdl.conf
if [ -d "$P/plasma/org.aurora.awdl" ] && [ -d /usr/share/plasma/plasmoids ]; then
  rm -rf /usr/share/plasma/plasmoids/org.aurora.awdl
  cp -r "$P/plasma/org.aurora.awdl" /usr/share/plasma/plasmoids/org.aurora.awdl
  chmod -R a+rX /usr/share/plasma/plasmoids/org.aurora.awdl
fi

# The installing user may always use the service, whatever polkit says (single-user laptops; and a
# desktop without a polkit agent). Others still go through polkit (org.aurora.awdl.use).
install -d /etc/systemd/system/aurora-awdld.service.d
{
  echo "# written by aurora-awdl's install.sh"
  echo "[Service]"
  echo "ExecStart="
  echo "ExecStart=/usr/bin/aurora-awdld${USER_NAME:+ --allow-user $USER_NAME}"
} > /etc/systemd/system/aurora-awdld.service.d/10-installer.conf

refresh_caches

# The command-line receiver (user unit, also under its old name) holds awdl0 and port 8770 too
as_user systemctl --user disable --now aurora-airdrop.service
as_user systemctl --user disable --now aurora-awdl.service
pkill -INT -f 'aurora[-_](airdrop|awdl)(\.cli)? .*receive' 2>/dev/null || true

if have_systemd; then
  systemctl reenable aurora-awdld.service >/dev/null 2>&1 || true
  if [ -e /sys/class/net/awdl0 ]; then
    systemctl restart aurora-awdld.service
  else
    warn "no awdl0 interface yet: the service starts once it appears. What is missing:"
    /usr/bin/aurora-awdl doctor || true
  fi
fi

# Start the panel icon in the running session (it starts by itself at the next login)
if [ -n "$USER_UID" ] && [ -d "/run/user/$USER_UID" ]; then
  envs=$(tr '\0' '\n' < "/proc/$(pgrep -u "$USER_UID" -n -x 'plasmashell|gnome-shell|Hyprland|waybar' 2>/dev/null \
         || echo self)/environ" 2>/dev/null | grep -E '^(DISPLAY|WAYLAND_DISPLAY|XDG_CURRENT_DESKTOP)=' | tr '\n' ' ' || true)
  if [ -n "$envs" ]; then
    pkill -u "$USER_UID" -f 'aurora_awdl.gtk_app' 2>/dev/null || true
    sudo -u "$USER_NAME" env $envs XDG_RUNTIME_DIR="/run/user/$USER_UID" \
      DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$USER_UID/bus" \
      setsid -f /usr/bin/aurora-awdl-gtk --background >/dev/null 2>&1 || true
  fi
fi

say "Installed. Open \"AWDL\" from the app menu or the panel icon; turn it on, then choose who may send to you. If something does not work: aurora-awdl doctor"
have_systemd && systemctl --no-pager --lines=0 status aurora-awdld.service 2>/dev/null | sed -n '1,3p' || true
