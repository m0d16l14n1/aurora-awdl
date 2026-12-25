# SPDX-License-Identifier: GPL-2.0-only
"""Shared clipboard: one copied thing, the way both devices describe it to each other.

A copy is told of, not sent: short text comes along, everything else is a type with its size or a file
with its name, and is asked for when it is needed.

The helper for macOS uses this file too: standard library only, and nothing newer than Python 3.9.
"""

from __future__ import annotations

import base64
import errno
import os
from pathlib import Path
import secrets
import shutil
import stat
import threading
import time
from typing import Callable, Dict, Iterable, Iterator, List, Optional

TEXT, HTML, RTF, PNG = "text/plain", "text/html", "text/rtf", "image/png"
SHARED = (TEXT, HTML, RTF, PNG)  # what both sides know

# Text up to this size travels with the news that something was copied; anything else when it is asked for
INLINE_MAX = 256 * 1024
MAX_IMAGE = 256 << 20
MAX_LIST = 50000  # files in a folder
CHUNK = 256 << 10

_CLOCK = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)


class ClipError(Exception):
    """Something the user can be told. status: what the other device answered with, or 0."""

    def __init__(self, text: str, status: int = 0) -> None:
        super().__init__(text)
        self.status = status


def now() -> float:
    """Seconds on a clock that goes on while the computer sleeps, which time.monotonic() does not."""
    return time.clock_gettime(_CLOCK)


class Copy:
    """Something copied on this device. Without any content: something the others must not have."""

    def __init__(self, data: Optional[Dict[str, bytes]] = None,
                 lazy: Optional[Dict[str, Callable[[], bytes]]] = None, files: Iterable[Path] = ()) -> None:
        self.data, self.lazy, self.files = dict(data or {}), dict(lazy or {}), list(files)
        self.id, self.at = secrets.token_hex(8), now()

    def __bool__(self) -> bool:
        return bool(self.data or self.lazy or self.files)

    def describe(self) -> dict:
        """The news of it. OSError if the files are gone."""
        left, inline, files = INLINE_MAX, {}, []
        for mime, raw in self.data.items():
            if len(raw) <= left:
                inline[mime] = base64.b64encode(raw).decode("ascii")
                left -= len(raw)
        for p in self.files:
            st = p.stat()
            folder = stat.S_ISDIR(st.st_mode)
            files.append({"name": p.name, "size": 0 if folder else st.st_size, "mtime": int(st.st_mtime),
                          "dir": folder})
        types = {m: len(r) for m, r in self.data.items()}
        types.update({m: -1 for m in self.lazy})
        return {"id": self.id, "age": now() - self.at, "data": inline, "types": types, "files": files}

    def read(self, mime: str) -> bytes:
        if mime in self.data:
            return self.data[mime]
        return self.lazy[mime]()


class Once:
    """Content that is fetched the first time it is asked for, and kept."""

    def __init__(self, get: Callable[[], bytes]) -> None:
        self._get, self._lock = get, threading.Lock()
        self._raw: Optional[bytes] = None

    def __call__(self) -> bytes:
        with self._lock:
            if self._raw is None:
                self._raw = self._get()
            return self._raw


def split_path(path: str) -> Optional[List[str]]:
    """The names in a path inside a copied folder. None if it could lead anywhere else."""
    parts = path.split("/")
    for p in parts:
        if p in ("", ".", "..") or "\0" in p or len(p.encode("utf-8", "surrogatepass")) > 255:
            return None
    return parts


def open_inside(top: Path, inner: str) -> int:
    """A file that was copied (inner is ""), or one in a folder that was copied. Nothing else: no way up,
    no links. FileNotFoundError if there is no such file."""
    parts = split_path(inner) if inner else []
    if parts is None:
        raise FileNotFoundError(errno.ENOENT, "no such file")
    fd = -1
    try:
        # The user may have copied a link itself; what is in a folder is taken as it is
        fd = os.open(str(top), os.O_RDONLY | os.O_NONBLOCK)
        for i, part in enumerate(parts):
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_DIRECTORY if i < len(parts) - 1 else 0)
            down = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = down
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise FileNotFoundError(errno.ENOENT, "not a file")
        return fd
    except OSError as exc:
        if fd >= 0:
            os.close(fd)
        if isinstance(exc, (FileNotFoundError, PermissionError)):
            raise
        raise FileNotFoundError(errno.ENOENT, exc.strerror or "no such file") from exc


def list_inside(top: Path) -> List[dict]:
    """All that is in a folder, each folder before what is in it."""
    out: List[dict] = []

    def walk(path: str, prefix: str) -> None:
        with os.scandir(path) as it:
            entries = sorted(it, key=lambda e: e.name)
        for e in entries:
            folder = e.is_dir(follow_symlinks=False)
            if not folder and not e.is_file(follow_symlinks=False):
                continue
            if len(out) >= MAX_LIST:
                raise ClipError("that folder has too many files")
            st = e.stat(follow_symlinks=False)
            out.append({"path": prefix + e.name, "size": 0 if folder else st.st_size, "mtime": int(st.st_mtime),
                        "dir": folder})
            if folder:
                walk(e.path, prefix + e.name + "/")
    walk(str(top), "")
    return out


def pieces(fh, left: int) -> Iterator[bytes]:
    """Exactly `left` bytes of an open file. OSError if it has become shorter."""
    while left > 0:
        piece = fh.read(min(CHUNK, left))
        if not piece:
            raise OSError(errno.EIO, "the file became shorter")
        left -= len(piece)
        yield piece


class Shelf:
    """A folder for files that came with a copy. They have to be there for as long as they can be pasted,
    so the last few copies stay, and everything goes when we start again."""

    KEEP = 3

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self._n = 0

    def clear(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def new(self) -> Path:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._n += 1
        box = self.root / f"{self._n:04d}"
        shutil.rmtree(box, ignore_errors=True)
        box.mkdir(mode=0o700)
        return box

    def prune(self) -> None:
        """After a copy was put on the clipboard."""
        try:
            boxes = sorted(p for p in self.root.iterdir() if p.is_dir())
        except OSError:
            return
        for old in boxes[:-self.KEEP]:
            shutil.rmtree(old, ignore_errors=True)

    def room(self, size: int, reserve: int = 1 << 30) -> bool:
        """Whether size bytes fit, with enough left for the system to live."""
        probe: Optional[Path] = self.root
        while probe is not None and not probe.exists():
            probe = probe.parent if probe.parent != probe else None
        return probe is not None and shutil.disk_usage(probe).free >= size + reserve
