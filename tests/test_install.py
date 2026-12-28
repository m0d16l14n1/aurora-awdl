# SPDX-License-Identifier: GPL-2.0-only
"""install.sh puts the program where it works, and takes all of it away again.

It runs as the root of a user namespace of its own, in a root folder in memory, and sees no processes or
services of this computer. AWDL_SERVICE_BUILD names the folder with the finished aurora-awdl and aurora-awdld,
AWDL_UI_BUILD the finished build of ui/ (else that part is left out).
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVICE = os.environ.get("AWDL_SERVICE_BUILD", "")
BUILD = os.environ.get("AWDL_UI_BUILD", "")
VERSION = re.search(r'^version = "(.+)"', (ROOT / "service/Cargo.toml").read_text(), re.M)[1]
WRITTEN = """usr/bin usr/lib/systemd/system usr/lib/systemd/user usr/lib/qt6/qml/org/aurora/awdl usr/share/dbus-1/system.d
usr/share/dbus-1/system-services usr/share/polkit-1/actions usr/share/applications usr/share/kio/servicemenus
usr/share/nautilus-python/extensions usr/share/nemo/actions usr/share/Thunar/sendto usr/share/plasma/plasmoids
usr/share/icons/hicolor/scalable/apps usr/share/icons/hicolor/symbolic/apps etc/xdg/autostart etc/systemd/system
etc/systemd/system/aurora-awdld.service.d etc/udev/rules.d etc/modprobe.d var/lib"""
# A root folder in memory. What is written to is a folder there, full of links to the real files
SANDBOX = r"""
R=$T/root; mount -t tmpfs t "$T"; mkdir -p "$R/orig" "$R/proc" "$R/run" "$R/tmp" "$R/home2"
mount --rbind / "$R/orig"; mount -t proc proc "$R/proc"
shopt -s nullglob
links() { local all=("$1"/* "$1"/.[!.]*); [ ${#all[@]} = 0 ] || ln -st "$R$1" "${all[@]/#//orig}"; }
for f in /*; do
  case $f in /proc|/run|/tmp) ;; *) if [ -L "$f" ]; then cp -P "$f" "$R$f"; else ln -s "/orig$f" "$R$f"; fi ;; esac
done
for d in $WRITTEN; do
  at=
  for part in ${d//\// }; do
    at=$at/$part
    if [ -L "$R$at" ] || [ ! -e "$R$at" ]; then
      rm -f "$R$at"; mkdir "$R$at"; if [ -d "$at" ]; then links "$at"; fi
    fi
  done
done
exec env -u T chroot "$R" /bin/bash -ec "$INSIDE"
"""
INSIDE = r"""
new() { find /usr /etc /var ! -type d ! -lname '/orig/*' ! -name '*cache*' 2>/dev/null | sort; }
quiet() { "$@" > /tmp/log 2>&1 || { cat /tmp/log; exit 1; }; }
export HOME=/home2 XDG_RUNTIME_DIR=/home2 XDG_CONFIG_HOME=/home2 XDG_CACHE_HOME=/home2 WAYLAND_DISPLAY= DISPLAY=
cd "$SRC"
quiet bash ./install.sh --uninstall --purge  # an older one of this computer
new > /tmp/before
quiet bash ./install.sh --no-deps $OPTIONS
if [ -n "$KEEP" ]; then  # a newer version, whose window cannot be built
  mkdir /tmp/bin; printf '#!/bin/sh\nexit 1\n' > /tmp/bin/cmake; chmod 755 /tmp/bin/cmake
  PATH=/tmp/bin:$PATH AWDL_UI_BUILD= quiet bash ./install.sh --no-deps
  echo '{"do":"hint"}' | timeout 20 /usr/lib/aurora-awdl/session 2>/dev/null | head -c 10; echo " KEPT"
fi
echo INSTALLED; new | comm -13 /tmp/before -
echo RUN; aurora-awdl --version; aurora-awdld --version
echo '{"do":"hint"}' | timeout 20 aurora-awdl session 2>/dev/null | head -c 10; echo
if [ -x /usr/bin/aurora-awdl-ui ]; then
  QT_QPA_PLATFORM=offscreen timeout 20 aurora-awdl-gtk --demo=main --shot=/tmp/a.png 2>&1
fi
quiet bash ./install.sh --uninstall --purge
echo LEFT; new | comm -13 /tmp/before -
"""


@unittest.skipUnless(SERVICE, "AWDL_SERVICE_BUILD is not set")
@unittest.skipUnless(shutil.which("unshare") and shutil.which("bash"), "no unshare")
class InstallTests(unittest.TestCase):
    def run_it(self, options="", **env):
        with tempfile.TemporaryDirectory() as t:
            vars = {k: v for k, v in os.environ.items() if not k.startswith(("SUDO_", "AWDL_", "QML", "LD_"))}
            res = subprocess.run(["unshare", "-rUmpf", "--mount-proc", "bash", "-ec", SANDBOX], capture_output=True, text=True, timeout=float(os.environ.get("AWDL_TEST_TIMEOUT", 100)),
                                 env={**vars, "T": t, "SRC": str(ROOT), "OPTIONS": options, "WRITTEN": WRITTEN, "INSIDE": INSIDE, "KEEP": "",
                                      "AWDL_SERVICE_BUILD": SERVICE, **env})
        if "INSTALLED" not in res.stdout and "mount" in res.stderr:
            self.skipTest(f"no user namespace: {res.stderr.strip()[-200:]}")
        self.assertEqual(res.returncode, 0, res.stdout[-3000:] + res.stderr[-3000:])
        out = res.stdout
        self.before = out.split("INSTALLED\n")[0]
        parts = [out.split("INSTALLED\n")[1].split("RUN\n")[0], out.split("RUN\n")[1].split("LEFT\n")[0], out.split("LEFT\n")[1]]
        return [p.splitlines() for p in parts]

    def test_without_the_window(self):
        files, ran, left = self.run_it("--no-window")
        self.assertTrue("/usr/bin/aurora-awdld" in files)
        self.assertFalse([f for f in files if "aurora-awdl-ui" in f or "/qml/" in f or "plasmoids" in f])
        self.assertEqual(ran, [f"aurora-awdl {VERSION}", f"aurora-awdld {VERSION}", '{"t":"clip'])
        self.assertEqual(left, [])

    @unittest.skipUnless(BUILD, "AWDL_UI_BUILD is not set")
    def test_with_the_window(self):
        files, ran, left = self.run_it(AWDL_UI_BUILD=BUILD)
        for name in ("bin/aurora-awdl-ui", "bin/aurora-awdl-gtk", "lib/aurora-awdl/window-files.txt"):
            self.assertTrue("/usr/" + name in files, name)
        self.assertTrue([f for f in files if f.endswith("/qml/org/aurora/awdl/qmldir")])
        self.assertEqual(ran[2], '{"t":"clip')
        self.assertIn("saved", ran[3])
        self.assertEqual(left, [])

    @unittest.skipUnless(BUILD, "AWDL_UI_BUILD is not set")
    def test_a_window_that_is_kept(self):
        """One from before 2.2 starts /usr/lib/aurora-awdl/session."""
        files, ran, left = self.run_it(AWDL_UI_BUILD=BUILD, KEEP="yes")
        self.assertTrue({"/usr/bin/aurora-awdl-ui", "/usr/lib/aurora-awdl/session", "/usr/lib/aurora-awdl/window-files.txt"} <= set(files), files)
        self.assertIn('{"t":"clip KEPT', self.before)
        self.assertIn("saved", ran[3])
        self.assertEqual(left, [])


if __name__ == "__main__":
    unittest.main()
