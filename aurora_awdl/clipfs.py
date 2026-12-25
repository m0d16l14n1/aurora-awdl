# SPDX-License-Identifier: GPL-2.0-only
"""Files that are on another device, as files here: a small read-only FUSE file system.

A file manager reads the list of copied files just to label its Paste action, so downloading cannot
start there. Instead the list names files in this mount. They have their names and sizes at once, and
their bytes come over the network when somebody reads them: the paste is an ordinary copy, with the
file manager's own progress bar and Cancel button.

It speaks the kernel's protocol directly (linux/fuse.h, 7.31); fusermount3 does the mounting, so no
library and no privileges are needed.
"""

from __future__ import annotations

import array
from dataclasses import dataclass, field
import errno
import logging
import os
from pathlib import Path
import queue
import shutil
import socket
import stat
import struct
import subprocess
import threading
import time
from typing import Callable, Iterable, Optional, Protocol

LOG = logging.getLogger(__name__)

_IN = struct.Struct("=IIQQIIII")
_OUT = struct.Struct("=IiQ")
_ATTR = struct.Struct("=6Q10I")
_DIRENT = struct.Struct("=QQII")

LOOKUP, FORGET, GETATTR, OPEN, READ, STATFS, RELEASE = 1, 2, 3, 14, 15, 17, 18
FLUSH, INIT, OPENDIR, READDIR, RELEASEDIR, ACCESS, INTERRUPT, DESTROY, BATCH_FORGET = 25, 26, 27, 28, 29, 34, 36, 38, 42

ASYNC_READ, PARALLEL_DIROPS = 1 << 0, 1 << 18
KEEP_CACHE = 1 << 1
VALID = 3600  # seconds the kernel may keep names and sizes: nothing here changes
MAX_READ = 128 * 1024


class Stream(Protocol):
    def read(self, n: int) -> bytes: ...
    def close(self) -> None: ...


@dataclass
class Entry:
    """A file or folder to show. open(offset) gives its bytes from there on; ls() what is in a folder."""

    name: str
    size: int = 0
    mtime: float = 0.0
    is_dir: bool = False
    open: Optional[Callable[[int], Stream]] = None
    ls: Optional[Callable[[], Iterable["Entry"]]] = None


@dataclass
class _Node:
    id: int
    entry: Entry
    parent: int
    children: Optional[dict[str, int]] = None
    lock: threading.Lock = field(default_factory=threading.Lock)


class _Handle:
    """One open file. Reads come in order most of the time, so one stream is kept going, and a little of
    what it brought: the kernel reads ahead with several requests that may overtake each other."""

    KEEP = 4 << 20
    SKIP = 4 << 20  # reading on to a place this near is faster than asking for it

    def __init__(self, entry: Entry) -> None:
        self.entry = entry
        self.jobs: queue.SimpleQueue = queue.SimpleQueue()
        self._stream: Optional[Stream] = None
        self._buf = bytearray()
        self._base = 0
        self._lost: Optional[Exception] = None

    def close(self) -> None:
        stream, self._stream = self._stream, None
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass

    def read(self, off: int, n: int) -> bytes:
        n = min(n, self.entry.size - off)
        if n <= 0:
            return b""
        if self._lost is not None:
            raise self._lost  # the kernel has asked for more in advance: each would wait as long again
        for again in (True, False):
            try:
                return self._read(off, n)
            except (OSError, EOFError) as exc:
                self.close()
                LOG.debug("reading %s at %d: %s", self.entry.name, off, exc)
                if not again or isinstance(exc, TimeoutError):
                    self._lost = exc
                    raise
        raise AssertionError

    def _read(self, off: int, n: int) -> bytes:
        end = self._base + len(self._buf)
        if self._stream is None or not self._base <= off <= end + self.SKIP:
            self.close()
            assert self.entry.open is not None
            self._stream = self.entry.open(off)
            self._buf.clear()
            self._base = end = off
        while end < off + n:
            piece = self._stream.read(min(off + n - end, 1 << 20))
            if not piece:
                raise EOFError("the other device ended it early")
            self._buf += piece
            end += len(piece)
        out = bytes(self._buf[off - self._base:off - self._base + n])
        if len(self._buf) > 2 * self.KEEP:
            cut = len(self._buf) - self.KEEP
            del self._buf[:cut]
            self._base += cut
        return out


def available() -> bool:
    return shutil.which("fusermount3") is not None and os.access("/dev/fuse", os.R_OK | os.W_OK)


class ClipFs:
    """The mount. publish() adds a folder of files and returns their paths; only the newest KEEP folders
    stay, so that a copy which is still running is not cut off by the next thing that is copied."""

    KEEP = 4

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._fd = -1
        self._lock = threading.Lock()
        self._nodes: dict[int, _Node] = {}
        self._next_node = 2
        self._handles: dict[int, _Handle] = {}
        self._next_handle = 1
        self._uid, self._gid = os.getuid(), os.getgid()
        self._write_lock = threading.Lock()

    # ------------------------------------------------------------ mount

    def start(self) -> None:
        self.unmount()  # what a run before this one left behind when it was killed
        self.path.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._nodes = {1: _Node(1, Entry("", is_dir=True, mtime=time.time()), 1, {})}
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with ours, theirs:
            done = subprocess.run(
                ["fusermount3", "-o", f"ro,nosuid,nodev,noexec,fsname=aurora-clip,subtype=aurora-clip,max_read={MAX_READ}",
                 "--", str(self.path)],
                env={**os.environ, "_FUSE_COMMFD": str(theirs.fileno())}, pass_fds=(theirs.fileno(),),
                capture_output=True, text=True, timeout=10)
            if done.returncode != 0:
                raise OSError(errno.EPERM, f"fusermount3: {done.stderr.strip()}")
            ours.settimeout(5)
            _data, anc, _flags, _addr = ours.recvmsg(1, socket.CMSG_SPACE(4))
        fds = array.array("i")
        for level, kind, raw in anc:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                fds.frombytes(raw[:4])
        if not fds:
            raise OSError(errno.EPROTO, "fusermount3 gave no connection")
        self._fd = fds[0]
        os.set_inheritable(self._fd, False)
        threading.Thread(target=self._loop, args=(self._fd,), name="clipfs", daemon=True).start()

    def unmount(self) -> None:
        subprocess.run(["fusermount3", "-u", "-z", "--", str(self.path)], capture_output=True, timeout=10, check=False)

    def stop(self) -> None:
        if self._fd < 0:
            return
        self.unmount()  # the kernel ends the connection, and with it the loop, which closes the descriptor
        self._fd = -1
        with self._lock:
            handles = list(self._handles.values())
            self._handles.clear()
        for h in handles:
            h.jobs.put(None)
        try:
            self.path.rmdir()
        except OSError:
            pass

    # ------------------------------------------------------------- tree

    def publish(self, folder: str, entries: Iterable[Entry]) -> list[Path]:
        with self._lock:
            root = self._nodes[1]
            assert root.children is not None
            self._drop_locked(root.children.pop(folder, 0))
            while len(root.children) >= self.KEEP:
                self._drop_locked(root.children.pop(next(iter(root.children))))
            node = self._add_locked(root, Entry(folder, is_dir=True, mtime=time.time()))
            node.children = {}
            names = [self._add_locked(node, e).entry.name for e in entries]
        return [self.path / folder / n for n in names]

    def _add_locked(self, parent: _Node, entry: Entry) -> _Node:
        node = _Node(self._next_node, entry, parent.id)
        self._next_node += 1
        self._nodes[node.id] = node
        assert parent.children is not None
        parent.children[entry.name] = node.id
        return node

    def _drop_locked(self, nid: int) -> None:
        node = self._nodes.pop(nid, None)
        for child in (node.children or {}).values() if node else ():
            self._drop_locked(child)

    def _node(self, nid: int) -> _Node:
        node = self._nodes.get(nid)
        if node is None:
            raise OSError(errno.ESTALE, "gone")
        return node

    def _children(self, node: _Node) -> dict[str, int]:
        if not node.entry.is_dir:
            raise OSError(errno.ENOTDIR, node.entry.name)
        with node.lock:  # ls() goes over the network: once per folder
            if node.children is None:
                found = list(node.entry.ls()) if node.entry.ls is not None else []
                with self._lock:
                    node.children = {}
                    for e in found:
                        self._add_locked(node, e)
            return node.children

    # --------------------------------------------------------- protocol

    def _reply(self, unique: int, data: bytes = b"", err: int = 0) -> None:
        try:
            os.writev(self._reply_fd, [_OUT.pack(_OUT.size + len(data), -err, unique), data])
        except OSError as exc:
            if exc.errno not in (errno.ENOENT, errno.ENODEV, errno.EBADF):  # interrupted, or unmounted
                LOG.debug("clipfs reply: %s", exc)

    def _loop(self, fd: int) -> None:
        self._reply_fd = fd
        try:
            while True:
                try:
                    msg = os.read(fd, 256 * 1024)
                except OSError as exc:
                    if exc.errno in (errno.EINTR, errno.ENOENT, errno.EAGAIN):
                        continue
                    break  # ENODEV: unmounted
                _len, op, unique, nid, _uid, _gid, _pid, _pad = _IN.unpack_from(msg)
                body = msg[_IN.size:]
                if op in (FORGET, BATCH_FORGET, INTERRUPT):
                    continue
                if op == DESTROY:
                    break
                if op in (LOOKUP, READDIR):  # may ask the other device what is in a folder
                    threading.Thread(target=self._answer, args=(op, unique, nid, body), daemon=True).start()
                else:
                    self._answer(op, unique, nid, body)
        finally:
            os.close(fd)

    def _answer(self, op: int, unique: int, nid: int, body: bytes) -> None:
        try:
            out = self._do(op, unique, nid, body)
        except OSError as exc:
            self._reply(unique, err=exc.errno or errno.EIO)
        except Exception:
            LOG.exception("clipfs request %d", op)
            self._reply(unique, err=errno.EIO)
        else:
            if out is not None:
                self._reply(unique, out)

    def _attr(self, node: _Node) -> bytes:
        e = node.entry
        # Nothing can be written here, but a pasted copy takes this mode along and is the user's own
        mode = stat.S_IFDIR | 0o755 if e.is_dir else stat.S_IFREG | 0o644
        t = max(0, int(e.mtime))
        size = 0 if e.is_dir else e.size
        return _ATTR.pack(node.id, size, (size + 511) // 512, t, t, t, 0, 0, 0, mode, 1, self._uid, self._gid, 0,
                          MAX_READ, 0)

    def _do(self, op: int, unique: int, nid: int, body: bytes) -> Optional[bytes]:
        """The answer, or None if it comes later."""
        if op == INIT:
            major, minor, ahead, flags = struct.unpack_from("=IIII", body)
            if major != 7 or minor < 23:
                raise OSError(errno.EPROTO, f"FUSE {major}.{minor}")
            return struct.pack("=IIIIHHIIHHI", 7, min(minor, 31), ahead, flags & (ASYNC_READ | PARALLEL_DIROPS),
                               16, 12, 4096, 1, 0, 0, 0).ljust(64, b"\0")
        if op == LOOKUP:
            name = os.fsdecode(body.split(b"\0", 1)[0])
            child = self._children(self._node(nid)).get(name)
            if child is None:
                raise OSError(errno.ENOENT, name)
            node = self._node(child)
            # The root's own folders come and go
            valid = VALID if nid != 1 else 0
            return struct.pack("=QQQQII", node.id, 0, valid, valid, 0, 0) + self._attr(node)
        if op == GETATTR:
            return struct.pack("=QII", VALID if nid != 1 else 0, 0, 0) + self._attr(self._node(nid))
        if op == OPEN:
            node = self._node(nid)
            handle = _Handle(node.entry)
            with self._lock:
                fh, self._next_handle = self._next_handle, self._next_handle + 1
                self._handles[fh] = handle
            threading.Thread(target=self._read_loop, args=(handle,), name="clipfs-read", daemon=True).start()
            return struct.pack("=QIi", fh, KEEP_CACHE, 0)
        if op == READ:
            fh, off, size = struct.unpack_from("=QQI", body)
            with self._lock:
                handle = self._handles.get(fh)
            if handle is None:
                raise OSError(errno.EBADF, "closed")
            handle.jobs.put((unique, off, size))
            return None
        if op == RELEASE:
            (fh,) = struct.unpack_from("=Q", body)
            with self._lock:
                handle = self._handles.pop(fh, None)
            if handle is not None:
                handle.jobs.put(None)
            return b""
        if op == OPENDIR:
            self._node(nid)
            return struct.pack("=QIi", 0, 0, 0)
        if op == READDIR:
            _fh, off, size = struct.unpack_from("=QQI", body)
            return self._readdir(self._node(nid), off, size)
        if op in (RELEASEDIR, FLUSH, ACCESS):
            return b""
        if op == STATFS:
            return struct.pack("=5Q4I", 0, 0, 0, len(self._nodes), 0, MAX_READ, 255, MAX_READ, 0).ljust(80, b"\0")
        raise OSError(errno.ENOSYS, "")

    def _readdir(self, node: _Node, off: int, size: int) -> bytes:
        listing = [(node.id, ".", True), (node.parent, "..", True)]
        for name, nid in list(self._children(node).items()):
            child = self._nodes.get(nid)
            if child is not None:
                listing.append((nid, name, child.entry.is_dir))
        out = bytearray()
        for i, (nid, name, is_dir) in enumerate(listing[off:], off + 1):
            raw = os.fsencode(name)
            rec = _DIRENT.pack(nid, i, len(raw), stat.S_IFDIR >> 12 if is_dir else stat.S_IFREG >> 12) + raw
            rec += b"\0" * (-len(rec) % 8)
            if len(out) + len(rec) > size:
                break
            out += rec
        return bytes(out)

    def _read_loop(self, handle: _Handle) -> None:
        while (job := handle.jobs.get()) is not None:
            unique, off, size = job
            try:
                data, err = handle.read(off, size), 0
            except Exception as exc:
                LOG.info("Reading %s from the other device failed: %s", handle.entry.name, exc)
                data, err = b"", errno.EIO
            self._reply(unique, data, err)
        handle.close()
