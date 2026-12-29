# SPDX-License-Identifier: GPL-2.0-only
"""`sudo aurora-awdl airplay receive`: the photos are those of whoever typed it. In a network namespace, with a second user."""

import ctypes
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import threading
import unittest

from tests.tools import ROOT, built, wait_for

INSIDE = os.environ.get("AWDL_TEST_NS") == "airplay"
COMMAND = os.environ.get("AWDL_TEST_COMMAND") or built("aurora-awdl")
SPACE = ["unshare", "-U", "--map-root-user", "--map-auto", "-mn"]
DISK = Path("/mnt")  # one in memory, which is gone with the namespace
ME, FRIENDS = 1000, 1001
SETUP = """
mount -t sysfs sysfs /sys  # the interfaces of this namespace
mount -t tmpfs tmpfs /mnt
echo 'root:x:0:0::/mnt/root:/bin/sh\nme:x:1000:1000::/mnt/me:/bin/sh' >/mnt/passwd
echo 'root:x:0:\nme:x:1000:\nfriends:x:1001:me' >/mnt/group
mount --bind /mnt/passwd /etc/passwd
mount --bind /mnt/group /etc/group
ip link set lo up
ip link add awdl0 address 02:aa:00:00:00:01 type veth peer name awdlb address 02:bb:00:00:00:02
for i in awdl0 awdlb; do echo 0 > /proc/sys/net/ipv6/conf/$i/accept_dad; ip link set $i up; done
exec "$0" -W ignore -m unittest -v tests.test_airplay
"""


@unittest.skipIf(INSIDE, "this is the run inside")
class InNamespace(unittest.TestCase):
    def test_receiver(self):
        if not COMMAND:
            self.skipTest("the command is not built")
        probe = subprocess.run([*SPACE, "sh", "-ec", "ip link add x type veth; chown 1000:1001 /proc/self/fd/0; :"],
                               stdin=subprocess.PIPE, capture_output=True)
        if probe.returncode:
            self.skipTest("no namespaces with more than one user")
        res = subprocess.run([*SPACE, "sh", "-ec", SETUP, sys.executable], env={**os.environ, "AWDL_TEST_NS": "airplay"}, cwd=ROOT,
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, f"\n{res.stdout[-3000:]}\n{res.stderr[-6000:]}")


@unittest.skipUnless(INSIDE, "runs inside the namespace")
class Receiver(unittest.TestCase):
    def setUp(self):
        for home, owner in (("root", 0), ("me", ME)):
            subprocess.run(["rm", "-rf", DISK / home], check=True)
            self.folder(home, owner, owner, 0o700)

    def folder(self, name, owner, group, mode):
        path = DISK / name
        path.mkdir(exist_ok=True)
        os.chown(path, owner, group)
        path.chmod(mode)
        return path

    def start(self, *args, sudo=True):
        env = {k: v for k, v in os.environ.items() if k not in ("SUDO_UID", "PKEXEC_UID")}
        env |= {"HOME": str(DISK / "root")} | ({"SUDO_UID": str(ME)} if sudo else {})
        p = subprocess.Popen([COMMAND, "airplay", "receive", "--no-ble", "--name", "Test", *map(str, args)], env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        self.addCleanup(p.stderr.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        return p

    def connect(self, p):
        """To the receiver, once it is there"""
        def attempt():
            self.assertIsNone(p.poll(), "it ended")
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.settimeout(10)
            try:
                s.connect(("fe80::aa:ff:fe00:1", 7000, 0, socket.if_nametoindex("awdl0")))
                return s
            except OSError:
                s.close()
        s = wait_for(attempt, "the receiver")
        self.addCleanup(s.close)
        return s

    def photo(self, s, data=b"\xff\xd8photo"):
        s.sendall(b"PUT /photo HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(data) + data)
        return s.recv(1000).split(b"\r\n")[0]

    def photos(self, folder, owner):
        self.assertEqual({p.stat().st_uid for p in [folder, *folder.iterdir()]}, {owner})
        return sorted(p.suffix for p in folder.iterdir())

    def test_downloads_of_who_typed_sudo(self):
        p = self.start()
        s = self.connect(p)
        self.assertIn(b"200", self.photo(s))
        self.assertIn(b"200", self.photo(s, b"\x89PNG"))
        # Only a thread that is gone by now was the user
        for task in Path(f"/proc/{p.pid}/task").iterdir():
            status = dict(line.split(":", 1) for line in (task / "status").read_text().splitlines())
            self.assertEqual((status["Uid"].split(), status["Gid"].split()), (["0"] * 4, ["0"] * 4), status["Name"])
            self.assertEqual(status["CapEff"], status["CapPrm"], status["Name"])
        self.assertEqual(self.photos(DISK / "me/Downloads/AirPlay", ME), [".jpg", ".png"])
        self.assertEqual((DISK / "me/Downloads").stat().st_uid, ME)
        self.assertEqual(list((DISK / "root").iterdir()), [])
        p.send_signal(signal.SIGINT)
        self.assertEqual(p.wait(10), 0)

    def test_downloads_have_another_name(self):
        (DISK / "me/.config").mkdir()
        (DISK / "me/.config/user-dirs.dirs").write_text('XDG_DOWNLOAD_DIR="$HOME/Загрузки"\n')
        s = self.connect(self.start())
        self.assertIn(b"200", self.photo(s))
        self.assertEqual(self.photos(DISK / "me/Загрузки/AirPlay", ME), [".jpg"])

    def test_root_itself(self):
        s = self.connect(self.start(sudo=False))
        self.assertIn(b"200", self.photo(s))
        self.assertEqual(self.photos(DISK / "root/Downloads/AirPlay", 0), [".jpg"])

    def test_a_folder_of_a_group(self):
        """The user may write there only as one of a group"""
        shared = self.folder("shared", 0, FRIENDS, 0o770)
        s = self.connect(self.start("--dir", shared))
        self.assertIn(b"200", self.photo(s))
        self.assertEqual([p.stat().st_uid for p in shared.iterdir()], [ME])

    def test_a_folder_the_user_has_mounted(self):
        """Like sshfs or an encrypted one: the kernel lets only the user in, not even root. This one is full."""
        folder, asked = self.folder("me/mounted", ME, ME, 0o700), []
        fuse = os.open("/dev/fuse", os.O_RDWR)
        self.addCleanup(os.close, fuse)
        options = f"fd={fuse},rootmode=40000,user_id={ME},group_id={ME}".encode()
        if ctypes.CDLL(None, use_errno=True).mount(b"test", bytes(folder), b"fuse", 0, options):
            self.skipTest(f"no FUSE here: {os.strerror(ctypes.get_errno())}")
        self.addCleanup(subprocess.run, ["umount", "-l", folder], check=True)
        LOOKUP, FORGET, GETATTR, INIT, CREATE, INTERRUPT, BATCH_FORGET, ENOENT, ENOSPC, ENOSYS = 1, 2, 3, 26, 35, 36, 42, 2, 28, 38

        def serve():
            while True:
                try:
                    _, what, number, _, uid = struct.unpack_from("<IIQQI", os.read(fuse, 1 << 20))
                except OSError:
                    return  # unmounted
                asked.append((what, uid))
                if what in (FORGET, INTERRUPT, BATCH_FORGET):
                    continue
                error, answer = {LOOKUP: ENOENT, CREATE: ENOSPC, GETATTR: 0, INIT: 0}.get(what, ENOSYS), b""
                if what == INIT:
                    answer = struct.pack("<4I2H2I2HI28x", 7, 31, 0, 0, 0, 0, 4096, 1, 0, 0, 0)
                elif what == GETATTR:
                    answer = struct.pack("<QII6Q10I", 0, 0, 0, 1, *[0] * 8, 0o40700, 2, ME, ME, 0, 4096, 0)
                os.write(fuse, struct.pack("<IiQ", 16 + len(answer), -error, number) + answer)
        threading.Thread(target=serve, daemon=True).start()
        p = self.start("--dir", folder)
        self.assertEqual(p.wait(10), 1)
        self.assertIn("No space left", p.stderr.read())
        self.assertIn((CREATE, ME), asked)

    def test_not_where_only_root_may(self):
        """Neither by name nor by a link: it does not start, and says why"""
        self.folder("me/Downloads", ME, ME, 0o700)
        (DISK / "me/Downloads/AirPlay").symlink_to(DISK / "root")
        for args in ((), ("--dir", DISK / "root")):
            p = self.start(*args)
            self.assertEqual(p.wait(10), 1)
            self.assertIn("with your own rights", p.stderr.read())
        # ~ is the home of the same user
        s = self.connect(self.start("--dir", "~/here"))
        self.assertIn(b"200", self.photo(s))
        self.assertEqual(self.photos(DISK / "me/here", ME), [".jpg"])
        self.assertEqual(list((DISK / "root").iterdir()), [])
