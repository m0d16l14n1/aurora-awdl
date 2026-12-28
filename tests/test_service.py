# SPDX-License-Identifier: GPL-2.0-only
"""aurora-awdld over a real D-Bus, talking to a second engine over a veth pair.

Needs no root and no container: the module runs itself again in new user, network and mount
namespaces with a session bus of its own, where a veth pair stands in for the radio. Skipped
where user namespaces or PyGObject are missing.

    python3 -m unittest tests.test_service
"""

import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from tests.ui_probe import Ui

ROOT = Path(__file__).resolve().parent.parent
INSIDE = os.environ.get("AWDL_TEST_NS") == "1"


def _program(variable: str, name: str, module: str) -> list:
    """The one that is named, else what cargo built last, else the older one in Python."""
    if path := os.environ.get(variable):
        return [path]
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "service" / "target"))
    built = [p for kind in ("debug", "release") if (p := target / kind / name).exists()]
    if built:
        return [str(max(built, key=lambda p: p.stat().st_mtime))]
    return [sys.executable, "-W", "ignore", "-m", module]


DAEMON = _program("AWDL_TEST_DAEMON", "aurora-awdld", "aurora_awdl.daemon")
COMMAND = _program("AWDL_TEST_COMMAND", "aurora-awdl", "aurora_awdl.cli")
SETUP = """
mount -t sysfs sysfs /sys  # the interfaces of this namespace
ip link set lo up
ip link add awdl0 address 02:aa:00:00:00:01 type veth peer name awdlb address 02:bb:00:00:00:02
for i in awdl0 awdlb; do echo 0 > /proc/sys/net/ipv6/conf/$i/accept_dad; ip link set $i up; done
exec dbus-run-session -- "$0" -W ignore -m unittest -v ${AWDL_TEST_ONLY:+-k "$AWDL_TEST_ONLY"} tests.test_service
"""


def _missing() -> str:
    for tool in ("unshare", "ip", "dbus-run-session", "openssl"):
        if not shutil.which(tool):
            return f"{tool} not installed"
    try:
        from gi.repository import Gio  # noqa: F401
    except ImportError:
        return "PyGObject not installed"
    probe = subprocess.run(["unshare", "-rUmn", "ip", "link", "add", "x", "type", "veth"], capture_output=True)
    return "" if probe.returncode == 0 else "no unprivileged user namespaces"


@unittest.skipIf(INSIDE, "this is the run inside")
class InNamespace(unittest.TestCase):
    def test_service(self):
        why = _missing()
        if why:
            self.skipTest(why)
        env = {**os.environ, "AWDL_TEST_NS": "1", "AURORA_AWDL_BUS": "session"}
        res = subprocess.run(["unshare", "-rUmn", "sh", "-ec", SETUP, sys.executable], env=env, cwd=ROOT,
                             capture_output=True, text=True, timeout=240)
        self.assertEqual(res.returncode, 0, f"\n{res.stdout[-3000:]}\n{res.stderr[-6000:]}")


def digest(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def let_go(fd: int) -> bool:
    """The other end of this pipe is closed."""
    return bool(select.select([fd], [], [], 0)[0])


def tree(top: Path) -> dict:
    return {str(p.relative_to(top)): (digest(p) if p.is_file() else "") for p in sorted(top.rglob("*"))}


@unittest.skipUnless(INSIDE, "runs inside the namespace")
class ServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(cls.clean_up)
        cls.daemon = cls.peer = None
        from gi.repository import Gio
        from aurora_awdl.engine import Engine
        cls.tmp = tempfile.TemporaryDirectory(prefix="awdl-service-")
        cls.dir = Path(cls.tmp.name)
        cls.state = cls.dir / "state"
        (cls.state / "outgoing").mkdir(parents=True)
        (cls.state / "outgoing" / "left-over").write_text("from a run that was killed")
        cls.log = open(cls.dir / "daemon.log", "w+")
        cls.daemon = subprocess.Popen(
            [*DAEMON, "--session-bus", "--no-ble", "--no-polkit", "--no-neighbors", "--quiet-start", "0", "--state-dir", str(cls.state), "--name", "Aurora Air", "-v"],
            stdout=cls.log, stderr=subprocess.STDOUT, cwd=ROOT)
        cls.bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        cls.logind()
        cls.accept = True
        cls.events = []

        def emit(kind, payload):
            cls.events.append((kind, payload))
            if kind == "offer" and cls.accept is not None:
                threading.Timer(0.1, lambda: cls.peer.answer(payload["id"], cls.accept)).start()
        cls.peer = Engine(emit=emit, ifname="awdlb", computer_name="Test iPhone", model="iPhone", ble=False,
                          quiet_start=0, neighbors=False, staging_dir=cls.dir / "peer-in",
                          cert_dir=cls.dir / "peer-tls", trust_path=cls.dir / "peer-trust.json")
        cls.wait(lambda: cls.call("GetState"), "the service on the bus")
        cls.call("SetEnabled", "(b)", True)
        cls.peer.set_enabled(True)
        cls.wait(lambda: cls.call("GetState")["enabled"] and cls.peer.enabled, "both ends on", 8)
        cls.call("SetReceiveMode", "(si)", "everyone", 0)
        cls.peer.set_receive_mode("everyone", 0)
        cls.call("Browse", "(b)", True)
        cls.peer.browse(True)
        cls.wait(lambda: cls.near() and [p for p in cls.peer.peers() if p["resolved"]], "each sees the other")

    @classmethod
    def logind(cls):
        """Just enough of systemd-logind on this private bus to see who keeps the computer awake."""
        from gi.repository import Gio, GLib
        cls.awake = []  # what was asked for, and our end of the lock: at its end once the service let go

        def inhibit(_c, _s, _p, _i, _m, params, inv):
            ours, theirs = os.pipe()
            fds = Gio.UnixFDList()
            handle = fds.append(theirs)
            os.close(theirs)
            inv.return_value_with_unix_fd_list(GLib.Variant("(h)", (handle,)), fds)
            cls.awake.append((params.unpack(), ours))
        node = Gio.DBusNodeInfo.new_for_xml(
            '<node><interface name="org.freedesktop.login1.Manager"><method name="Inhibit">'
            + '<arg type="s" direction="in"/>' * 4 + '<arg type="h" direction="out"/></method></interface></node>')
        cls.login1 = Gio.DBusConnection.new_for_address_sync(
            os.environ["DBUS_SESSION_BUS_ADDRESS"], Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
            | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
        cls.login1.register_object("/org/freedesktop/login1", node.interfaces[0], inhibit, None, None)
        Gio.bus_own_name_on_connection(cls.login1, "org.freedesktop.login1", Gio.BusNameOwnerFlags.NONE, None, None)
        loop = GLib.MainLoop()
        cls.addClassCleanup(loop.quit)
        threading.Thread(target=loop.run, daemon=True).start()

    @classmethod
    def clean_up(cls):
        if cls.peer is not None:
            cls.peer.shutdown()
        if cls.daemon is None:
            return
        cls.daemon.terminate()
        code = cls.daemon.wait(20)
        cls.log.seek(0)
        text = cls.log.read()
        cls.log.close()
        cls.tmp.cleanup()
        if code != 0 or "Traceback" in text:
            raise AssertionError(f"the service ended with {code}:\n{text[-4000:]}")

    @classmethod
    def call(cls, method, sig=None, *args, fdlist=None):
        from gi.repository import Gio, GLib
        name, path = "org.aurora.Awdl1", "/org/aurora/Awdl1"
        params = GLib.Variant(sig, args) if sig else None
        if fdlist is not None:
            out, _ = cls.bus.call_with_unix_fd_list_sync(name, path, name, method, params, None,
                                                         Gio.DBusCallFlags.NONE, 60000, fdlist, None)
        else:
            out = cls.bus.call_sync(name, path, name, method, params, None, Gio.DBusCallFlags.NONE, 60000, None)
        out = out.unpack() if out is not None else ()
        return out[0] if len(out) == 1 else out

    @classmethod
    def wait(cls, pred, what, timeout=30):
        from gi.repository import GLib
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                got = pred()
            except GLib.Error:
                got = None
            if got:
                return got
            time.sleep(0.05)
        cls.log.flush()
        raise AssertionError(f"timeout waiting for {what}; the service: {cls.call('GetState')}; the peer: "
                             f"{cls.peer.state()}\n{Path(cls.log.name).read_text()[-3000:]}")

    @classmethod
    def near(cls):
        return [p for p in cls.call("GetPeers") if p["resolved"]]

    def ended(self, tid):
        return self.wait(lambda: next((t for t in self.call("GetTransfers") if t["id"] == tid and
                                       t["state"] not in ("waiting", "sending", "receiving")), None), f"{tid} to end")

    def send_files(self, paths, break_off=False):
        from gi.repository import Gio
        from aurora_awdl import outbox
        ours, theirs = outbox.socket_pair()
        fdlist = Gio.UnixFDList()
        handle = fdlist.append(theirs.fileno())
        theirs.close()

        def hand_over():
            with ours:
                if break_off:
                    ours.send(b"Dhalf")
                else:
                    outbox.offer(ours, paths)
        t = threading.Thread(target=hand_over)
        t.start()
        try:
            return self.call("SendFiles", "(sh)", self.near()[0]["id"], handle, fdlist=fdlist)
        finally:
            t.join()

    def peer_got(self, n=1):
        """What arrived at the peer in its latest transfer."""
        got = self.wait(lambda: [t for t in self.peer.transfers() if t["direction"] == "in" and
                                 t["state"] == "done"][-1:], "the peer to have it")
        return [Path(p) for p in got[0]["paths"]]

    def test_1_many_files_and_a_folder(self):
        src = self.dir / "src"
        (src / "Trip" / "day 1" / "empty").mkdir(parents=True)
        (src / "Trip" / "day 1" / "a.jpg").write_bytes(os.urandom(300000))
        (src / "Trip" / "notes.txt").write_text("hello\n" * 100)
        (src / "Trip" / "secret").symlink_to("/etc/passwd")
        many = []
        for i in range(450):  # more than one D-Bus message, or Outbox.HELD_MAX, can carry
            p = src / f"photo {i}.jpg"
            p.write_bytes(os.urandom(500 + i))
            many.append(p)
        big = src / "video.mov"
        big.write_bytes(os.urandom(20 << 20))
        t = self.ended(self.send_files([src / "Trip", *many, big]))
        self.assertEqual((t["state"], t["error"]), ("done", ""))
        got = self.peer_got()
        want = tree(src)
        del want["Trip/secret"]
        root = min(got, key=lambda p: len(p.parts)).parent
        self.assertEqual(tree(root), want)
        self.wait(lambda: not list(self.state.glob("outgoing/*")), "the outbox to be emptied")
        fds = [os.readlink(f) for f in Path(f"/proc/{self.daemon.pid}/fd").iterdir() if f.is_symlink()]
        self.assertFalse([f for f in fds if "/src/" in f], "descriptors left open")

    def test_2_half_an_offer_sends_nothing(self):
        from gi.repository import GLib
        before = len(self.call("GetTransfers"))
        with self.assertRaisesRegex(GLib.Error, "went away"):
            self.send_files([], break_off=True)
        self.assertEqual(len(self.call("GetTransfers")), before)

    def test_3_receive_decline_cancel(self):
        f = self.dir / "in.bin"
        f.write_bytes(os.urandom(3 << 20))
        me = self.peer.peers()[0]["id"]
        self.peer.send(me, [f])
        offer = self.wait(lambda: self.call("GetOffers"), "the request")[0]
        self.assertEqual(offer["sender"], "Test iPhone")
        self.assertTrue(self.call("Answer", "(sb)", offer["id"], True))
        t = self.wait(lambda: [t for t in self.call("GetTransfers") if t["direction"] == "in" and
                               t["state"] == "done"], "it to arrive")[-1]
        self.assertEqual(digest(t["paths"][0]), digest(f))
        # declined
        tid = self.peer.send(me, [f])
        offer = self.wait(lambda: self.call("GetOffers"), "the second request")[0]
        self.call("Answer", "(sb)", offer["id"], False)
        self.wait(lambda: [t for t in self.peer.transfers() if t["id"] == tid and t["state"] == "declined"], "declined")
        # the sender gives up while the question is open: it goes away
        tid = self.peer.send(me, [f])
        self.wait(lambda: self.call("GetOffers"), "the third request")
        self.peer.cancel(tid)
        self.wait(lambda: not self.call("GetOffers"), "the request to go away", timeout=10)

    def test_4_no_sleep_during_a_transfer(self):
        self.wait(lambda: all(let_go(fd) for _, fd in self.awake), "the locks of earlier transfers to end")
        before = len(self.awake)
        type(self).accept = None  # they think about it
        try:
            tid = self.send_files([ROOT / "README.md"])
            self.wait(lambda: len(self.awake) > before, "the lock")
            what, who, _why, mode = self.awake[-1][0]
            self.assertEqual((what, who, mode), ("idle", "AWDL", "block"))
            time.sleep(0.3)
            self.assertFalse(let_go(self.awake[-1][1]))
        finally:
            type(self).accept = True
        self.assertTrue(self.call("Cancel", "(s)", tid))
        self.ended(tid)
        self.wait(lambda: let_go(self.awake[-1][1]), "the lock to end")
        self.assertEqual(len(self.awake), before + 1)

    def test_4_cancel_while_they_think(self):
        type(self).accept = None
        try:
            f = self.dir / "out.bin"
            f.write_bytes(b"x" * 1000)
            tid = self.send_files([f])
            self.wait(lambda: self.peer.offers(), "their prompt")
            t0 = time.monotonic()
            self.assertTrue(self.call("Cancel", "(s)", tid))
            self.assertEqual(self.ended(tid)["state"], "cancelled")
            self.assertLess(time.monotonic() - t0, 3)
            self.wait(lambda: not self.peer.offers(), "their prompt to go away", timeout=10)
        finally:
            type(self).accept = True

    def test_5_text_title_stays_in_its_folder(self):
        tid = self.call("SendText", "(sss)", self.near()[0]["id"], "hello there", "../../../../tmp/awdl-escape")
        self.assertEqual(self.ended(tid)["state"], "done")
        self.assertFalse(Path("/tmp/awdl-escape.txt").exists())

    # ------------------------------------ the interface's core (ui/core)

    def ui(self, **options):
        ui = Ui(options)
        self.addCleanup(ui.close)
        self.wait(lambda: ui.part("main").get("page") == "ready", "the interface to be ready")
        return ui

    def test_6_ui_shows_what_is(self):
        ui = self.ui()
        self.call("SetReceiveMode", "(si)", "contacts", 0)
        self.wait(lambda: ui.part("main")["mode"] == "contacts", "the mode")
        ui.do("mode", mode="everyone", seconds=600)
        self.wait(lambda: ui.part("main")["timed"] and ui.part("main")["line"].startswith("Until "), "the time limit")
        self.assertGreater(self.call("GetState")["until"], time.time() + 500)
        ui.do("mode", mode="everyone", seconds=0)
        self.wait(lambda: self.call("GetState")["until"] == 0, "no time limit")
        self.assertEqual(ui.said("toast"), [])

    def test_6_ui_looks_for_devices_while_it_is_open(self):
        def looking():
            return self.call("GetState")["browsing"]
        self.call("Browse", "(b)", False)
        self.wait(lambda: not looking(), "the search of the command line to end", timeout=8)
        ui = self.ui()
        self.assertFalse(looking())
        ui.do("view", name="popup", on=True)
        self.wait(looking, "the search")
        self.wait(lambda: ui.part("peers"), "the devices in the popup")
        ui.do("view", name="popup", on=False)
        self.wait(lambda: not looking(), "the search to end", timeout=9)
        ui.do("view", name="popup", on=True)
        self.wait(looking, "the search again")
        ui.close()  # it ends with the program too
        self.wait(lambda: not looking(), "the search to end with the program", timeout=9)
        self.call("Browse", "(b)", True)

    def test_6_ui_sends_files(self):
        ui = self.ui()
        a, b = self.dir / "ui" / "a", self.dir / "ui" / "b"
        for d in (a, b / "in it"):
            d.mkdir(parents=True)
        (a / "photo é 1.jpg").write_bytes(os.urandom(3_000_000))
        (b / "photo é 1.jpg").write_bytes(os.urandom(200_000))
        (b / "in it" / "text.txt").write_text("in a folder")
        ui.do("view", name="main", on=True)
        peer = self.wait(lambda: ui.part("peers"), "the devices")[0]
        self.assertTrue(peer["ready"])
        files = [(a / "photo é 1.jpg").as_uri(), str(b / "photo é 1.jpg"), (b / "in it").as_uri()]
        ui.do("send", id=peer["key"], files=files)
        self.wait(lambda: [t for t in ui.part("transfers") if t["tone"] == "good" and "3 items" in t["title"]],
                  "the transfer to end")
        got = self.peer_got()
        want = {digest(a / "photo é 1.jpg"), digest(b / "photo é 1.jpg"), digest(b / "in it" / "text.txt")}
        have = {digest(f) for p in got for f in ([p] if p.is_file() else p.rglob("*")) if f.is_file()}
        self.assertEqual(have, want)
        self.assertEqual(ui.said("toast"), [])

    def test_6_ui_sends_text_and_may_be_declined(self):
        ui = self.ui()
        ui.do("view", name="main", on=True)
        peer = self.wait(lambda: ui.part("peers"), "the devices")[0]
        type(self).accept = False
        try:
            ui.do("pick", text="a word", title="Note")
            self.wait(lambda: ui.part("pending").get("count"), "the choice")
            ui.do("send", id=peer["key"])
            row = self.wait(lambda: [t for t in ui.part("transfers") if t["again"]], "a second chance")[0]
            self.assertIn("declined", row["line"])
        finally:
            type(self).accept = True
        ui.do("retry", id=row["key"])
        self.wait(lambda: ui.part("transfers")[0]["tone"] == "good", "the second try")

    def test_6_ui_answers(self):
        ui = self.ui()
        there = self.wait(lambda: [p for p in self.peer.peers() if p["resolved"]], "us")[0]["id"]
        src = self.dir / "from them.txt"
        src.write_text("hello")
        self.peer.send(there, [src])
        offer = self.wait(lambda: ui.part("offers"), "the request")[0]
        self.assertEqual((offer["sender"], offer["what"]), ("Test iPhone", "Would like to share from them.txt"))
        ui.do("answer", id=offer["key"], yes=True)
        self.wait(lambda: [t for t in ui.part("transfers") if t["saved"] and t["title"].startswith("from them")], "the file")
        self.assertEqual(ui.part("offers"), [])

    def test_6_a_time_limit_is_not_kept(self):
        """A restart in the ten minutes must not make everyone permanent."""
        def saved():
            return json.loads((self.state / "state.json").read_text())["receive_mode"]
        self.call("SetReceiveMode", "(si)", "contacts", 0)
        self.call("SetReceiveMode", "(si)", "everyone", 600)
        st = self.call("GetState")
        self.assertEqual((st["receive_mode"], st["lasting_mode"], saved()), ("everyone", "contacts", "contacts"))
        self.assertGreater(st["until"], time.time() + 500)
        self.call("SetReceiveMode", "(si)", "everyone", 0)
        self.assertEqual(saved(), "everyone")

    def command(self, *args, stdin=None, **kw):
        return subprocess.Popen([*COMMAND, *map(str, args)], cwd=ROOT, stdin=subprocess.PIPE if stdin else subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, **kw)

    def said(self, *args, stdin=None):
        """(exit code, stdout, stderr) of `aurora-awdl ARGS`."""
        p = self.command(*args, stdin=stdin)
        out, err = p.communicate(stdin, timeout=60)
        return p.returncode, out.strip(), err.strip()

    def test_6_command_line(self):
        self.assertEqual(self.said("discover", "-t", "2")[:2], (0, "Test iPhone  (iPhone)"))
        folder = self.dir / "from the command line"
        (folder / "in").mkdir(parents=True)
        (folder / "in" / "a.txt").write_text("a")
        tid = {t["id"] for t in self.call("GetTransfers")}
        self.assertEqual(self.said("send", "--to", "test iphone", folder, ROOT / "README.md"),
                         (0, "", "Waiting for Test iPhone…\nSent to Test iPhone"))
        (new,) = [t for t in self.call("GetTransfers") if t["id"] not in tid]
        self.assertEqual((new["state"], new["files"]), ("done", ["from the command line", "README.md"]))
        self.assertEqual(self.said("send", "--text", "-", stdin="from a pipe")[0], 0)
        self.assertEqual(self.said("send", "/no/such", "--to", "iphone"),
                         (1, "", "aurora-awdl: File not found: /no/such"))
        code, _, err = self.said("send", "--to", "Mac", "-t", "0.5", ROOT / "README.md")
        self.assertEqual((code, err), (1, "aurora-awdl: No device called “Mac” nearby. There is: Test iPhone"))
        self.assertEqual(self.said("status")[1].splitlines()[4], "service:   on, as “Aurora Air”. Receiving: Everyone")
        type(self).accept = False
        try:
            self.assertEqual(self.said("send", ROOT / "README.md"),
                             (1, "", "Waiting for Test iPhone…\nTest iPhone declined"))
        finally:
            type(self).accept = True

    def test_6_command_line_interrupted(self):
        before = {t["id"] for t in self.call("GetTransfers")}
        type(self).accept = None  # they think about it
        try:
            p = self.command("send", ROOT / "README.md")
            tid = self.wait(lambda: next((t["id"] for t in self.call("GetTransfers") if t["id"] not in before
                                          and t["state"] == "waiting"), None), "the question")
            self.addCleanup(p.kill)
            p.send_signal(signal.SIGINT)
            self.assertEqual(p.communicate(timeout=20)[1].splitlines()[-1], "Cancelled")
            self.assertEqual((p.returncode, self.ended(tid)["state"]), (130, "cancelled"))
        finally:
            type(self).accept = True

    def test_7_command_line_off_and_on(self):
        self.assertEqual(self.said("off"), (0, "AWDL is off", ""))
        self.assertEqual(self.said("send", ROOT / "README.md"),
                         (1, "", "aurora-awdl: AWDL is turned off. Turn it on: aurora-awdl on"))
        code, out, _ = self.said("on")
        self.assertEqual((code, out), (0, "AWDL is on, as “Aurora Air”. Receiving: Everyone"))
        self.wait(lambda: self.near(), "the peer again")

    def test_7_off_and_on(self):
        def saved():
            return json.loads((self.state / "state.json").read_text())["enabled"]
        self.assertTrue(saved())
        self.call("SetEnabled", "(b)", False)
        self.assertFalse(self.call("GetState")["enabled"])
        self.assertFalse(saved())
        for _ in range(3):  # quick changes of mind
            self.call("SetEnabled", "(b)", True)
            self.call("SetEnabled", "(b)", False)
        self.assertFalse(self.call("GetState")["enabled"])
        self.wait(lambda: not self.call("GetState")["enabled"] and self.call("GetState")["status"] == "off", "off")
        self.call("SetEnabled", "(b)", True)
        self.wait(lambda: self.near(), "the peer again")

    def test_7_one_port_number(self):
        """HTTP/3 has the port number of HTTPS, so that a firewall needs one rule; another where it is taken."""
        from aurora_awdl.quic import quic_available
        if not quic_available():
            self.skipTest("aioquic not installed")
        self.assertEqual(self.call("GetState")["quic_port"], 8770)
        self.addCleanup(self.peer.set_enabled, True)  # the next test needs it, however this one ends
        self.peer.set_enabled(False)
        self.wait(lambda: self.peer.status == "off", "the peer to stop")
        subprocess.run(["ip", "link", "set", "awdlb", "up"], check=True)
        # Its address is only there while it is up, and comes a little later
        self.wait(lambda: b"fe80::bb:ff:fe00:2" in subprocess.check_output(["ip", "-6", "address", "show", "dev", "awdlb"]),
                  "its address")
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as other:
            other.bind(("fe80::bb:ff:fe00:2", 8770, 0, socket.if_nametoindex("awdlb")))
            self.peer.set_enabled(True)
            self.wait(lambda: self.peer.enabled and self.near(), "the peer again")
            self.assertNotIn(self.peer.state()["quic_port"], (0, 8770))
            self.assertEqual(self.ended(self.send_files([ROOT / "README.md"]))["state"], "done")

    def test_8_the_interface_was_turned_off(self):
        """By hand, or by a program that tidies up networks: AWDL finds out and comes back."""
        from gi.repository import Gio
        name, states = "org.aurora.Awdl1", []  # it can be back before we ask
        self.bus.signal_subscribe(name, name, "StateChanged", None, None, Gio.DBusSignalFlags.NONE,
                                  lambda *a: states.append(a[5].unpack()[0]))
        subprocess.run(["ip", "link", "set", "awdl0", "down"], check=True)
        self.wait(lambda: any(not s["enabled"] for s in states), "the service to notice", 15)
        self.assertTrue(all(s["wanted"] for s in states))
        self.wait(lambda: self.call("GetState")["enabled"] and self.near(), "the peer again")
        end = self.ended(self.send_files([ROOT / "README.md"]))
        self.assertEqual((end["state"], end["peer_id"]), ("done", self.near()[0]["id"]))


if __name__ == "__main__":
    unittest.main()
