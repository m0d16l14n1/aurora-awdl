#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Install (or remove) aurora-awdl: the AWDL service, the window and the panel icon.
#
#   curl -fsSL https://raw.githubusercontent.com/m0d16l14n1/aurora-awdl/main/install.sh | sudo bash
#   curl -fsSL https://raw.githubusercontent.com/m0d16l14n1/aurora-awdl/main/install.sh | sudo bash -s -- --uninstall
#
# From a checkout: sudo ./install.sh [--uninstall [--purge]] [--no-deps] [--no-window]
# The service and the window are built here (a few minutes; needs Rust 1.89, the window also Qt 6.8).
# Finished builds are taken instead from AWDL_SERVICE_BUILD=DIR (with aurora-awdl and aurora-awdld in it)
# and AWDL_UI_BUILD=DIR. TMPDIR=DIR is where to build, /var/tmp if not set.
# Works on Arch Linux ARM / Omarchy (pacman), Debian (apt) and Fedora (dnf). NixOS: not this way.
set -euo pipefail

REPO=https://github.com/m0d16l14n1/aurora-awdl
LIB=/usr/lib/aurora-awdl
ACTION=install PURGE=no DEPS=yes WINDOW=yes NEED_RUST=
for a in "$@"; do
  case "$a" in
    --uninstall) ACTION=uninstall ;;
    --purge) PURGE=yes ;;
    --no-deps) DEPS=no ;;
    --no-window) WINDOW=no ;;
    -h|--help) sed -n '3,12p' "$0" 2>/dev/null || true; exit 0 ;;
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
# Rust as the desktop user has it: rustup puts it into their home, where root's PATH does not look
USER_HOME=$([ -n "$USER_NAME" ] && getent passwd "$USER_NAME" | cut -d: -f6 || true)
BUILD_PATH=$PATH${USER_HOME:+:$USER_HOME/.cargo/bin}
have_cargo() { PATH=$BUILD_PATH command -v cargo >/dev/null; }
have_systemd() { [ -d /run/systemd/system ]; }

FILES=(
  /usr/bin/aurora-awdl /usr/bin/aurora-awdld /usr/bin/aurora-awdl-ui
  /usr/bin/aurora-awdl-gtk /usr/bin/aurora-awdl-applet-ctl  # of the versions before 2.0
  /usr/lib/systemd/system/aurora-awdld.service
  /etc/systemd/system/aurora-awdld.service.d/10-installer.conf
  /usr/lib/systemd/user/aurora-awdl.service  # of the versions before 2.1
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

# The window and what Plasma's widget needs of it, as cmake wrote them down when it installed them
remove_window() {
  [ -f "$LIB/window-files.txt" ] || return 0
  while IFS= read -r f; do
    case "$f" in */aurora-awdl-ui|*/org/aurora/awdl/*) rm -f "$f"; rmdir -p --ignore-fail-on-non-empty "$(dirname "$f")" 2>/dev/null || true ;; esac
  done < "$LIB/window-files.txt"
}
stop_window() {  # of the desktop user, or of everybody
  pkill ${1:+-u "$1"} -x aurora-awdl-ui 2>/dev/null || true
  pkill ${1:+-u "$1"} -f 'aurora_awdl\.gtk_app' 2>/dev/null || true
}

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
  stop_window
  have_systemd && systemctl disable --now aurora-awdld.service 2>/dev/null || true
  as_user systemctl --user disable --now aurora-awdl.service
  remove_window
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
  ui=() build=()  # Rust, and the C compiler its TLS library and its linker need
  [ -n "${AWDL_SERVICE_BUILD:-}" ] || NEED_RUST=yes
  [ "$WINDOW" = no ] || [ -n "${AWDL_UI_BUILD:-}" ] || NEED_RUST=yes
  if command -v pacman >/dev/null; then
    [ -z "$NEED_RUST" ] || build=(gcc)
    [ -z "$NEED_RUST" ] || have_cargo || build+=(rust)
    if [ "$WINDOW" = yes ]; then
      ui=(qt6-base qt6-declarative qt6-svg qt6-wayland layer-shell-qt)
      [ -n "${AWDL_UI_BUILD:-}" ] || build+=(cmake ninja)
    fi
    pacman -S --needed --noconfirm python python-gobject iproute2 openssl bluez-utils polkit fuse3 "${ui[@]}" "${build[@]}" \
      || warn "pacman could not install everything"
  elif command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq || true
    [ -z "$NEED_RUST" ] || build=(gcc libc6-dev)
    [ -z "$NEED_RUST" ] || have_cargo || build+=(cargo)
    apt-get install -y --no-install-recommends python3 python3-gi iproute2 openssl bluez polkitd fuse3 "${build[@]}" \
      || warn "apt-get could not install everything"
    if [ "$WINDOW" = yes ]; then
      ui=(libqt6svg6 qt6-svg-plugins qt6-wayland qml6-module-{qtqml,qtquick,qtquick-window,qtquick-templates,qtquick-shapes,qtquick-dialogs})
      build=()
      [ -n "${AWDL_UI_BUILD:-}" ] || build=(cmake ninja-build g++ qt6-base-dev qt6-declarative-dev qt6-svg-dev)
      apt-get install -y --no-install-recommends "${ui[@]}" "${build[@]}" || warn "apt-get could not install what the window needs"
      # The popup at the panel, on desktops that can have it
      apt-get install -y --no-install-recommends qml6-module-org-kde-layershell 2>/dev/null || true
    fi
  elif command -v dnf >/dev/null; then
    [ -z "$NEED_RUST" ] || build=(gcc)
    [ -z "$NEED_RUST" ] || have_cargo || build+=(cargo)
    if [ "$WINDOW" = yes ]; then
      ui=(qt6-qtbase qt6-qtdeclarative qt6-qtsvg qt6-qtwayland layer-shell-qt)
      [ -n "${AWDL_UI_BUILD:-}" ] || build+=(cmake ninja-build gcc-c++ qt6-qtbase-devel qt6-qtdeclarative-devel qt6-qtsvg-devel)
    fi
    dnf install -y python3 python3-gobject iproute openssl bluez polkit fuse3 "${ui[@]}" "${build[@]}" \
      || warn "dnf could not install everything"
  else
    warn "unknown package manager: install Rust 1.89, a C compiler, BlueZ, Python 3 with PyGObject, iproute2, openssl, fuse3; for the window Qt 6.8 (base, declarative, svg), cmake, ninja and a C++ compiler"
  fi
fi
python3 -c 'from gi.repository import Gio' 2>/dev/null || warn "PyGObject not found: no shared clipboard and no second display"

# ---------------------------------------------------------------- the source
DOWN="" WORK=""; trap 'rm -rf ${DOWN:+"$DOWN"} ${WORK:+"$WORK"}' EXIT
SRC=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)
if [ -z "$SRC" ] || [ ! -f "$SRC/service/Cargo.toml" ]; then
  say "Downloading $REPO"
  DOWN=$(mktemp -d)
  curl -fsSL "$REPO/archive/refs/heads/main.tar.gz" | tar -xz -C "$DOWN"
  SRC=$(echo "$DOWN"/aurora-awdl-*)
fi
P=$SRC/packaging

# --------------------------------------- the service and the window, before anything is replaced
SERVICE=${AWDL_SERVICE_BUILD:-} BUILD=${AWDL_UI_BUILD:-}
if [ -z "$SERVICE" ] || { [ "$WINDOW" = yes ] && [ -z "$BUILD" ]; }; then
  # As the user, not as root; not in /tmp, which is often memory
  WORK=$(mktemp -d "${TMPDIR:-/var/tmp}/aurora-awdl-build-XXXXXX")
  mkdir "$WORK/src" "$WORK/src/packaging"
  # Not what was built in a checkout: that can be gigabytes
  tar -C "$SRC" --exclude=target --exclude=build --exclude='build-*' -cf - service ui | tar -C "$WORK/src" -xf -
  cp -r "$P/icons" "$WORK/src/packaging/"
  as_builder=(env PATH="$BUILD_PATH")
  if [ -n "$USER_NAME" ]; then chown -R "$USER_NAME" "$WORK"; as_builder=(sudo -u "$USER_NAME" -H env PATH="$BUILD_PATH"); fi
fi
if [ -z "$SERVICE" ]; then
  say "Building the service (a few minutes)"
  if ! (cd "$WORK/src/service" && "${as_builder[@]}" CARGO_TARGET_DIR="$WORK/service" cargo build --release --locked --bins) \
      > "$WORK/log" 2>&1; then
    grep -E '^error|requires rustc|not found' -A3 "$WORK/log" | tail -20 >&2 || true
    echo "The service could not be built, so nothing was changed. It needs Rust 1.89 or newer (cargo --version); where the distribution's is older, https://rustup.rs has it." >&2
    exit 1
  fi
  SERVICE=$WORK/service/release
fi
for f in aurora-awdl aurora-awdld; do
  "$SERVICE/$f" --version >/dev/null 2>&1 || { echo "$SERVICE/$f does not run here; nothing was changed" >&2; exit 1; }
done
if [ "$WINDOW" = yes ] && [ -z "$BUILD" ]; then
  say "Building the window (about a minute)"
  gen=(); command -v ninja >/dev/null && gen=(-G Ninja)
  if (cd "$WORK" && "${as_builder[@]}" cmake -S src/ui -B build "${gen[@]}" -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr \
      && "${as_builder[@]}" cmake --build build --parallel "$(nproc)") > "$WORK/log" 2>&1; then
    BUILD=$WORK/build
  else
    grep -iE 'error|could not' -A3 "$WORK/log" | tail -20 >&2 || true
    warn "the window could not be built; the service and the aurora-awdl command work without it"
    [ -f "$LIB/window-files.txt" ] && WINDOW=keep
  fi
fi

say "Installing into $LIB"
KEPT=
if [ "$WINDOW" = keep ]; then KEPT=$(cat "$LIB/window-files.txt"); else remove_window; fi
rm -rf "$LIB"; install -d "$LIB"
[ -z "$KEPT" ] || printf '%s\n' "$KEPT" > "$LIB/window-files.txt"
cp -r "$SRC/aurora_awdl" "$LIB/"
find "$LIB" -name '__pycache__' -prune -exec rm -rf {} + ; find "$LIB" -name '._*' -delete
chmod -R a+rX "$LIB"
# The service and the command. In place of a running one, not into it
for f in aurora-awdl aurora-awdld; do
  install -m755 "$SERVICE/$f" "/usr/bin/.$f.new" && mv -f "/usr/bin/.$f.new" "/usr/bin/$f"
done
# Still in Python: the shared clipboard and the second display of the window (session), and the command's
# airplay, clipboard, display and handoff (tools)
for pair in session:session tools:cli; do
  printf '#!/bin/sh\nexec env PYTHONPATH=%s${PYTHONPATH:+:$PYTHONPATH} python3 -m aurora_awdl.%s "$@"\n' \
    "$LIB" "${pair#*:}" > "$LIB/${pair%%:*}"
  chmod 755 "$LIB/${pair%%:*}"
done
[ "$WINDOW" = keep ] || rm -f /usr/bin/aurora-awdl-gtk /usr/bin/aurora-awdl-applet-ctl
if [ -n "$BUILD" ]; then
  cmake --install "$BUILD" --prefix /usr >/dev/null && cp "$BUILD/install_manifest.txt" "$LIB/window-files.txt" \
    && ln -sf aurora-awdl-ui /usr/bin/aurora-awdl-gtk  # its name before 2.0, in people's own shortcuts
fi

install -Dm644 "$P/systemd/aurora-awdld.service" /usr/lib/systemd/system/aurora-awdld.service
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
[ "$WINDOW" = keep ] || rm -rf /usr/share/plasma/plasmoids/org.aurora.awdl
if [ -n "$BUILD" ] && [ -d /usr/share/plasma/plasmoids ]; then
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

# The command-line receiver of the versions before 2.1 (user unit, also under its old name) holds awdl0
# and port 8770 too
as_user systemctl --user disable --now aurora-airdrop.service
as_user systemctl --user disable --now aurora-awdl.service
rm -f /usr/lib/systemd/user/aurora-awdl.service
as_user systemctl --user daemon-reload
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
  if [ -n "$envs" ] && [ -x /usr/bin/aurora-awdl-ui ]; then
    stop_window "$USER_UID"
    sudo -u "$USER_NAME" env $envs XDG_RUNTIME_DIR="/run/user/$USER_UID" \
      DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$USER_UID/bus" \
      setsid -f /usr/bin/aurora-awdl-ui --background >/dev/null 2>&1 || true
  fi
fi

say "Installed. Open \"AWDL\" from the app menu or the panel icon; turn it on, then choose who may send to you. If something does not work: aurora-awdl doctor"
have_systemd && systemctl --no-pager --lines=0 status aurora-awdld.service 2>/dev/null | sed -n '1,3p' || true
