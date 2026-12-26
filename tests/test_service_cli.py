# SPDX-License-Identifier: GPL-2.0-only
"""Pieces of the command line that need no service. Against a real one: tests/test_service.py."""

import contextlib
import io
from pathlib import Path
import re
import shlex
import unittest
from unittest import mock

try:
    from gi.repository import GLib
except ImportError:
    raise unittest.SkipTest("PyGObject not installed")

from aurora_awdl import cli, service_cli
from aurora_awdl.awdl import Problem
from aurora_awdl.service_cli import Progress, ask_in_terminal, find, matching


def device(name, model="", kind="phone", takes_files=True, resolved=True):
    return {"id": f"id-{name}", "name": name, "model": model, "kind": kind, "takes_files": takes_files,
            "resolved": resolved}


ANNA, ANNAS_IPAD, MAC = device("Anna"), device("Anna’s iPad", kind="tablet"), device("Büro", "Mac14,3", "desktop")


class Terminal(io.StringIO):
    def isatty(self):
        return True


class FakeService:
    def __init__(self, *peers):
        self.peers = list(peers)

    def call(self, method, *_):
        return self.peers if method == "GetPeers" else None

    def pause(self):
        pass


class WhichDeviceTests(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(service_cli, "SETTLE_SECONDS", 0.01)
        p.start()
        self.addCleanup(p.stop)

    def test_matching(self):
        near = [ANNA, ANNAS_IPAD, MAC]
        self.assertEqual(matching(near, "anna"), [ANNA])  # the exact name, though the other has it in it too
        self.assertEqual(matching(near, "ann"), [ANNA, ANNAS_IPAD])
        self.assertEqual(matching(near, "BÜRO"), [MAC])
        self.assertEqual(matching(near, "mac"), [MAC])
        self.assertEqual(matching(near, "tablet"), [ANNAS_IPAD])
        self.assertEqual(matching(near, "id-Büro"), [MAC])
        self.assertEqual(matching(near, ""), near)
        self.assertEqual(matching(near, "Otto"), [])

    def test_find(self):
        def never(_fits):
            self.fail("asked")
        self.assertEqual(find(FakeService(ANNA, MAC), "mac", 1, never), MAC)
        self.assertEqual(find(FakeService(MAC), "", 1, never), MAC)
        self.assertEqual(find(FakeService(ANNA, MAC), "", 1, lambda fits: fits[1]), MAC)
        busy = device("Busy", takes_files=False)
        for peers, want, text in (((), "", "No device nearby"), ((ANNA,), "Otto", "“Otto” nearby. There is: Anna"),
                                  ((busy,), "", "There is: Busy (takes no files now)"),
                                  ((device("Asleep", resolved=False),), "", "No device nearby")):
            with self.subTest(text), self.assertRaises(Problem) as caught:
                find(FakeService(*peers), want, 0.02, never)
            self.assertTrue(str(caught.exception).endswith(text), caught.exception)

    def ask(self, typed, stdin=Terminal):
        out = Terminal()
        with mock.patch("sys.stdin", stdin(typed)), contextlib.redirect_stderr(out):
            return ask_in_terminal([ANNA, MAC]), out.getvalue()

    def test_asking(self):
        picked, shown = self.ask("7\nx\n2\n")
        self.assertEqual(picked, MAC)
        self.assertTrue(shown.startswith("1  Anna  (phone)\n2  Büro  (Mac14,3)\n"))
        self.assertEqual(shown.count("Send to which one?"), 3)
        with self.assertRaisesRegex(Problem, "Nothing sent"):
            self.ask("\n")
        with self.assertRaisesRegex(Problem, "Pick one with --to"):
            self.ask("2\n", io.StringIO)  # a script: nobody to ask


class OutputTests(unittest.TestCase):
    def test_progress(self):
        for out, shown in ((Terminal(), "\r\x1b[KWaiting\r\x1b[K5 %\r\x1b[KSent\n"),
                           (io.StringIO(), "Waiting\nSent\n")):
            line = Progress(out)
            line.show("Waiting")
            line.show("Waiting")
            line.show("5 %", passing=True)
            line.show("Sent")
            line.end()
            self.assertEqual(out.getvalue(), shown)


class CtrlCTests(unittest.TestCase):
    def test_not_lost_in_a_callback(self):
        """What is raised while GLib calls us does not get out of there."""
        with mock.patch.object(service_cli, "_proxy"), mock.patch("signal.signal"):
            svc = service_cli.Service()

        def callback():
            svc._on_ctrl_c(2, None)
        GLib.idle_add(callback)
        with self.assertRaises(KeyboardInterrupt):
            svc.pause()
        with self.assertRaises(KeyboardInterrupt):  # at once everywhere else
            svc._on_ctrl_c(2, None)


class WithoutServiceTests(unittest.TestCase):
    def way(self, *argv, running="the service", uid=1000):
        args = cli.build_parser().parse_args(argv)
        with mock.patch.object(service_cli.Service, "running", return_value=running), \
                mock.patch("os.geteuid", return_value=uid):
            return cli._by_service(args)

    def test_which_way(self):
        self.assertEqual(self.way("send", "x"), "the service")
        self.assertEqual(self.way("send", "x", "--to", "Anna", "-t", "3"), "the service")
        self.assertEqual(self.way("discover"), "the service")
        for direct in (["--direct"], ["--to-model", "iPhone"], ["--no-ble"], ["--transport", "quic"],
                       ["--peer-ip", "fe80::1"]):
            self.assertIsNone(self.way("send", "x", *direct), direct)
        self.assertIsNone(self.way("-i", "awdlb", "send", "x"))
        self.assertIsNone(self.way("send", "x", running=None, uid=0))  # as root it can do it itself, as before
        with self.assertRaisesRegex(Problem, "aurora-awdl doctor"):
            self.way("send", "x", running=None)

    def test_nothing_or_both(self):
        for argv in (["send"], ["send", "x", "--text", "y"]):
            out = io.StringIO()
            with contextlib.redirect_stderr(out):
                self.assertEqual(cli.main(argv), 1)
            self.assertIn("files or folders to send, or --text", out.getvalue())


class Documentation(unittest.TestCase):
    def test_every_command_in_the_readme_exists(self) -> None:
        from aurora_awdl.cli import build_parser
        text = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
        found = re.findall(r"^(?:sudo )?aurora-awdl (.*)$", text, re.M) + re.findall(r"`aurora-awdl ([^`]*)`", text)
        self.assertGreater(len(found), 15)
        for command in found:
            words = shlex.split(command, comments=True)
            with self.subTest(command), contextlib.redirect_stderr(io.StringIO()) as err:
                try:
                    build_parser().parse_args(words)
                except SystemExit:
                    self.fail(err.getvalue())


if __name__ == "__main__":
    unittest.main()
