# SPDX-License-Identifier: GPL-2.0-only
"""What a copied thing looks like on the clipboard: the types that programs ask for."""

from __future__ import annotations

import mimetypes
import os
from pathlib import Path
import shutil
from typing import Callable, Iterable, Optional, Sequence
from urllib.parse import quote, unquote, urlsplit

from .wlclip import SECRET_MIME, TEXT_MIMES, Content, text_content

URI_LIST = "text/uri-list"
GNOME_FILES = "x-special/gnome-copied-files"
# The one picture type that every program takes; others are also offered as this
PNG = "image/png"
# An image file up to this size is also offered as a picture, for programs that do not take files
MAX_IMAGE_FILE = 64 * 1000 * 1000
# A text file up to this size can also be pasted as its text
MAX_TEXT_FILE = 1 << 20
SECRET = {SECRET_MIME: b"secret"}


def file_uri(path: os.PathLike | str) -> str:
    return "file://" + quote(os.fsencode(os.fspath(path)))


def files_content(paths: Sequence[Path], picture: bool = True, text: bool = False) -> dict[str, Content]:
    """Files to paste in a file manager, and a single image also as a picture; with `text`, a single text
    file also as its text."""
    uris = [file_uri(p) for p in paths]
    out: dict[str, Content] = {
        URI_LIST: "".join(u + "\r\n" for u in uris).encode(),
        GNOME_FILES: "\n".join(["copy", *uris]).encode(),
    }
    if len(paths) != 1:
        return out
    path = paths[0]
    mime = mimetypes.guess_type(path.name)[0] or ""
    try:
        size = path.stat().st_size if path.is_file() else -1
        if picture and mime.startswith("image/") and 0 <= size <= MAX_IMAGE_FILE:
            out.update(image_content(mime, path.read_bytes))
        elif text and mime == "text/plain" and 0 < size <= MAX_TEXT_FILE:
            out.update(text_content(path.read_text(encoding="utf-8")))
    except (OSError, UnicodeDecodeError):
        pass
    return out


def image_content(mime: str, data: bytes | Callable[[], bytes]) -> dict[str, Content]:
    """A picture in its own type, and as PNG, which is made when a program asks for it."""
    out: dict[str, Content] = {mime: data}
    if mime != PNG:
        out[PNG] = lambda: to_png(data() if callable(data) else data)
    return out


def to_png(raw: bytes) -> bytes:
    """Raises if the picture cannot be read."""
    import gi
    gi.require_version("GdkPixbuf", "2.0")
    from gi.repository import GdkPixbuf
    loader = GdkPixbuf.PixbufLoader()
    try:
        loader.write(raw)
    finally:
        loader.close()
    pix = loader.get_pixbuf()
    if pix is None:
        raise ValueError("not a picture")
    pix = pix.apply_embedded_orientation() or pix
    ok, png = pix.save_to_bufferv("png", [], [])
    if not ok:
        raise ValueError("cannot be made into a PNG")
    return bytes(png)


def paths_of(uri_list: bytes | str) -> list[Path]:
    """The local files in a text/uri-list."""
    text = uri_list.decode("utf-8", "replace") if isinstance(uri_list, bytes) else uri_list
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = urlsplit(line)
        if parts.scheme == "file" and parts.netloc in ("", "localhost", os.uname().nodename):
            out.append(Path(unquote(parts.path)))
    return out


def text_size(content: dict[str, Content]) -> int:
    raw = content.get(TEXT_MIMES[0], b"")
    return len(raw) if isinstance(raw, bytes) else 0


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
            boxes: Iterable[Path] = sorted(p for p in self.root.iterdir() if p.is_dir())
        except OSError:
            return
        for old in list(boxes)[:-self.KEEP]:
            shutil.rmtree(old, ignore_errors=True)

    def room(self, size: int, reserve: int = 1 << 30) -> bool:
        """Whether size bytes fit, with enough left for the system to live."""
        probe: Optional[Path] = self.root
        while probe is not None and not probe.exists():
            probe = probe.parent if probe.parent != probe else None
        return probe is not None and shutil.disk_usage(probe).free >= size + reserve


__all__ = ["URI_LIST", "GNOME_FILES", "PNG", "SECRET", "Shelf", "file_uri", "files_content",
           "image_content", "paths_of", "text_content", "text_size", "to_png"]
