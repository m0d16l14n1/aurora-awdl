# SPDX-License-Identifier: GPL-2.0-only
"""How files go from a desktop program to aurora-awdld for sending.

The service runs as root, so it never gets paths to open: the desktop program opens the files
as its user and hands over the descriptors. On the bus one message carries few of them (16 with
dbus-daemon), so they go over a socket pair instead, one packet each; the program keeps one end
and passes the other in the SendFiles call. A packet is a kind, a path relative to what is being
sent, and for a file its descriptor:

    D<path>   a folder (before anything in it)
    F<path>   a file, with one descriptor
    E         the end: without it the program went away half-way and nothing is sent

Outbox is the service's side. It copies nothing if it can: a file on the same btrfs or xfs is
cloned, and otherwise the descriptor stays open and a link to /proc/self/fd stands for the file.
Homes are often on another disk than /var/lib, and a copy would take the time and the space of
every video sent.
"""

from __future__ import annotations

import errno
import fcntl
import os
from pathlib import Path
import shutil
import socket
import stat
import tempfile
import threading
from typing import Sequence

from .archive import DISK_RESERVE, HELD_LINK, share_names

FICLONE = 0x40049409  # linux/fs.h
PACKET_MAX = 4096 + 64
ENTRIES_MAX = 50000


def socket_pair() -> tuple[socket.socket, socket.socket]:
    return socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)


def offer(sock: socket.socket, paths: Sequence[Path]) -> None:
    """The program's side: hand over files and folders. Links in a folder are left out, as in any
    upload. Raises OSError with the file name for one that cannot be read."""
    for path, name in zip([Path(p) for p in paths], share_names(paths)):
        if not path.is_dir():
            _offer_file(sock, path, name)
            continue
        sock.send(b"D" + os.fsencode(name))
        for where, folders, files in os.walk(path, onerror=_raise):
            folders[:] = sorted(d for d in folders if not os.path.islink(os.path.join(where, d)))
            rel = os.path.relpath(where, path)
            prefix = name if rel == "." else f"{name}/{rel}"
            for d in folders:
                sock.send(b"D" + os.fsencode(f"{prefix}/{d}"))
            for f in sorted(files):
                full = Path(where, f)
                if stat.S_ISREG(full.lstat().st_mode):
                    _offer_file(sock, full, f"{prefix}/{f}")
    sock.send(b"E")


def _raise(err: OSError) -> None:
    raise err


def _offer_file(sock: socket.socket, path: Path, name: str) -> None:
    # O_NONBLOCK: opening a named pipe would hang here; the service turns it down
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        socket.send_fds(sock, [b"F" + os.fsencode(name)], [fd])
    finally:
        os.close(fd)


def clean_part(name: str) -> str:
    """One component of a caller's path: never empty, '.' or '..', no separators."""
    base = os.path.basename(name.replace("\x00", "")).strip()
    return base if base not in ("", ".", "..") else "file"


class Outbox:
    """The files of one transfer on their way out, in a directory of their own."""

    HELD_MAX = 400  # descriptors kept open over all transfers; the service's limit is 1024
    _held = 0
    _held_lock = threading.Lock()

    def __init__(self, parent: Path) -> None:
        self.dir = Path(tempfile.mkdtemp(dir=parent))
        self.paths: list[Path] = []  # what is being sent, without the contents of folders
        self._fds: list[int] = []

    def fill(self, sock: socket.socket, timeout: float = 60.0) -> list[Path]:
        """Take everything the program sends until its end mark."""
        sock.settimeout(timeout)
        for _ in range(ENTRIES_MAX):
            packet, fds, flags, _addr = socket.recv_fds(sock, PACKET_MAX, 1)
            fd = fds[0] if fds else -1
            try:
                if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                    raise ValueError("a file name is too long, or there are too many open files")
                if not packet:
                    raise ValueError("the program that is sending went away")
                kind, name = packet[:1], os.fsdecode(packet[1:])
                if kind == b"E":
                    if not self.paths:
                        raise ValueError("there is nothing to send")
                    return self.paths
                if kind == b"D":
                    self.add_folder(name)
                elif kind == b"F" and fds:
                    fd = -1
                    self.add_file(name, fds[0])
                else:
                    raise ValueError("not a file or a folder")
            finally:
                if fd >= 0:
                    os.close(fd)
        raise ValueError(f"more than {ENTRIES_MAX} files at once")

    def _place(self, name: str) -> Path:
        parts = [clean_part(p) for p in name.split("/")]
        dest = self.dir.joinpath(*parts)
        if len(parts) == 1:
            self.paths.append(dest)
        return dest

    def add_folder(self, name: str) -> None:
        self._place(name).mkdir()

    def add_file(self, name: str, fd: int) -> None:
        """Takes the descriptor over, whatever happens."""
        dest = None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"{name} is not a regular file")
            dest = self._place(name)
            with open(dest, "xb") as out:
                try:
                    fcntl.ioctl(out.fileno(), FICLONE, fd)
                    return
                except OSError:
                    pass
                if not self._hold(fd):
                    self._copy(fd, st.st_size, out)
                    return
            held, fd = fd, -1
            self._fds.append(held)
            dest.unlink()
            dest.symlink_to(f"{HELD_LINK}{held}")
        finally:
            if fd >= 0:
                os.close(fd)

    def _hold(self, fd: int) -> bool:
        try:
            os.close(os.open(f"{HELD_LINK}{fd}", os.O_RDONLY | os.O_CLOEXEC))
        except OSError:
            return False  # root may not open it a second time: the user's own FUSE or NFS mount
        with Outbox._held_lock:
            if Outbox._held >= self.HELD_MAX:
                return False
            Outbox._held += 1
            return True

    def _copy(self, fd: int, size: int, out) -> None:
        if size + DISK_RESERVE > shutil.disk_usage(self.dir).free:
            raise OSError(errno.ENOSPC, "Not enough space on the system disk to send this")
        with os.fdopen(os.dup(fd), "rb") as src:
            src.seek(0)
            shutil.copyfileobj(src, out, 1 << 20)

    def close(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)
        fds, self._fds = self._fds, []
        for fd in fds:
            os.close(fd)
        with Outbox._held_lock:
            Outbox._held -= len(fds)
