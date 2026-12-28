#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# On a Mac: install (or remove) the clipboard helper, and pair with a computer that runs aurora-awdl.
#
#   curl -fsSL https://raw.githubusercontent.com/m0d16l14n1/aurora-awdl/main/mac/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/m0d16l14n1/aurora-awdl/main/mac/install.sh | bash -s -- --uninstall
#
# No root. Everything is in ~/.local/share/aurora-clip, ~/Library/Application Support/aurora-clip
# (this Mac's key and the paired computers), ~/Library/Caches/aurora-clip and one launchd agent.
set -euo pipefail

label=org.aurora.clip

end_helper() {
  launchctl bootout "gui/$(id -u)/$label" 2>/dev/null || true
  # It returns before the helper has ended, and until then a new one would be refused
  for _ in $(seq 50); do
    launchctl print "gui/$(id -u)/$label" >/dev/null 2>&1 || break
    sleep 0.1
  done
}

fetch() {
  local try
  for try in 1 2 3 4 5; do
    curl -fsSL --connect-timeout 15 "$1" -o "$2" && return 0
    sleep "$try"
  done
  echo "Could not download $1. Nothing was changed; try it again later." >&2
  return 1
}

main() {
  local raw=https://raw.githubusercontent.com/m0d16l14n1/aurora-awdl/main
  local lib="$HOME/.local/share/aurora-clip"
  local plist="$HOME/Library/LaunchAgents/$label.plist" log="$HOME/Library/Logs/aurora-clip.log"
  local action=install pair=yes a f src tmp py files
  # On a line of its own: the bash of macOS (3.2) makes one word of it after "local"
  files=(mac/aurora_clip/{__init__,clipcopy,clippair,cliplink,mdns}.py mac/aurora-clip.py)
  for a in "$@"; do
    case "$a" in
      --uninstall) action=uninstall ;;
      --no-pair) pair=no ;;
      *) echo "unknown option: $a" >&2; exit 2 ;;
    esac
  done
  [ "$(uname -s)" = Darwin ] || { echo "This part is for the Mac. On Linux, use install.sh of the project." >&2; exit 1; }
  [ "$(id -u)" != 0 ] || { echo "Run it as yourself, not as root." >&2; exit 1; }

  if [ "$action" = uninstall ]; then
    end_helper
    rm -f "$plist" "$log"
    rm -rf "$lib" "$HOME/Library/Application Support/aurora-clip" "$HOME/Library/Caches/aurora-clip"
    echo "Removed."
    return 0
  fi

  # Apple's own python3 first: macOS knows it, which matters for its permissions. Without the Command
  # Line Tools /usr/bin/python3 only asks to install them.
  py=/usr/bin/python3
  if ! xcode-select -p >/dev/null 2>&1; then
    py=$(ls /opt/homebrew/bin/python3 /usr/local/bin/python3 2>/dev/null | head -n 1 || true)
    if [ -z "$py" ]; then
      echo "This needs Python 3, which comes with Apple's Command Line Tools. macOS asks now whether to"
      echo "install them; when that is done, run this command again."
      xcode-select --install 2>/dev/null || true
      exit 1
    fi
  fi
  "$py" -c 'import sys; sys.exit(sys.version_info < (3, 9))' || { echo "$py is older than 3.9" >&2; exit 1; }

  src=$(cd "$(dirname "${BASH_SOURCE[0]:-/nowhere/x}")/.." 2>/dev/null && pwd || true)
  tmp=$(mktemp -d)
  trap "rm -rf '$tmp'" EXIT
  mkdir -p "$tmp/mac/aurora_clip"
  for f in "${files[@]}"; do
    if [ -n "$src" ] && [ -f "$src/mac/aurora-clip.py" ]; then cp "$src/$f" "$tmp/$f"
    else fetch "$raw/$f" "$tmp/$f"; fi
  done
  end_helper  # only now, when all of the new one is here
  mkdir -p "$(dirname "$lib")" "$(dirname "$plist")" "$(dirname "$log")"
  rm -rf "$lib"
  mv "$tmp" "$lib"

  cat > "$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$label</string>
  <key>ProgramArguments</key><array><string>$py</string><string>-u</string><string>$lib/mac/aurora-clip.py</string><string>run</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardErrorPath</key><string>$log</string>
</dict></plist>
PLIST
  launchctl bootstrap "gui/$(id -u)" "$plist"
  echo "Installed. It starts at every login. To remove it: the same command with  | bash -s -- --uninstall"
  [ "$pair" = no ] || "$py" "$lib/mac/aurora-clip.py" pair
}

# All of it has to be here before any of it runs
main "$@"
