# SPDX-License-Identifier: GPL-2.0-only
"""POSIX odc (070707) CPIO + gzip archive builder/extractor and UTI mapping.

Implements AWDL's upload wire format (gzip-compressed POSIX portable ASCII
CPIO archive) with strict path-traversal and symlink-escape protection.

Received uploads are also accepted as "application/x-dvzip", the form an
iPhone sends when the receiver advertises flag 0x02 (decode_upload_body):
the CPIO stream cut into frames, each a 4-byte big-endian word and that many
bytes. With bit 31 set the frame is stored as is (64 KiB of a JPEG, which
does not compress); otherwise it is one zlib stream (128 KiB of CPIO). SVR4
"newc" CPIO (070701/070702) is read too.
"""

from __future__ import annotations

import errno
import gzip
import io
import logging
import os
import re
import stat
import threading
import time
import zlib
from pathlib import Path, PurePosixPath
from typing import Callable, Iterable, Iterator, Optional, Sequence, Union

LOG = logging.getLogger(__name__)

# Taking a free name and making the file belong together. Taken again inside: a file can be the first
# thing that comes of its folder.
_EXTRACT_LOCK = threading.RLock()

CPIO_ODC_MAGIC = b"070707"
CPIO_ODC_HEADER_LEN = 76
CPIO_ODC_MAX_FILE = 0o77777777777  # the header's 11 octal digits: 8 GiB - 1
CPIO_NEWC_MAGICS = (b"070701", b"070702")
CPIO_NEWC_HEADER_LEN = 110
CPIO_TRAILER_NAME = "TRAILER!!!"
DEFAULT_MAX_EXTRACT_BYTES = 64 * 1024 * 1024 * 1024  # 64 GiB
# Top-level folders an iPhone wraps shared files in (seen in the Ask's FileBomPath:
# "./NSIRD_AirDrop_<6 chars>/<file>", and one "PHMediaFormatConversionRequest-<UUID>" per photo when
# several are shared from Photos). The files are kept, the folder is not. ask_wrapper_dirs() finds
# others by what the Ask says.
SENDER_WRAPPER_DIR = re.compile(
    r"NSIRD_[A-Za-z0-9_]+|PHMediaFormatConversionRequest-[0-9A-Fa-f-]{36}")
# Room left on the disk after a transfer (or 5 % of a small disk): a full system disk takes the
# desktop down with it.
DISK_RESERVE = 1 << 30
HELD_LINK = "/proc/self/fd/"  # a link to here is a file the service holds open (outbox.py)
_WRITE_BUFFER = 256 * 1024
MAX_NAME_BYTES = 240  # of the 255 Linux allows: room for the " (2)" a taken name gets

# Common file extensions -> Uniform Type Identifiers (UTI) used in /Ask metadata.
EXTENSION_TO_UTI: dict[str, str] = {
    ".jpg": "public.jpeg",
    ".jpeg": "public.jpeg",
    ".png": "public.png",
    ".gif": "com.compuserve.gif",
    ".webp": "org.webmproject.webp",
    ".heic": "public.heic",
    ".svg": "public.svg-image",
    ".pdf": "com.adobe.pdf",
    ".txt": "public.plain-text",
    ".md": "net.daringfireball.markdown",
    ".json": "public.json",
    ".xml": "public.xml",
    ".html": "public.html",
    ".htm": "public.html",
    ".csv": "public.comma-separated-values-text",
    ".mp3": "public.mp3",
    ".wav": "com.microsoft.waveform-audio",
    ".m4a": "public.mpeg-4-audio",
    ".flac": "org.xiph.flac",
    ".mp4": "public.mpeg-4",
    ".mov": "com.apple.quicktime-movie",
    ".mkv": "org.matroska.mkv",
    ".zip": "public.zip-archive",
    ".tar": "public.tar-archive",
    ".gz": "org.gnu.gnu-zip-archive",
    ".py": "public.python-script",
    ".c": "public.c-source",
    ".h": "public.c-header",
    ".sh": "public.shell-script",
}


def uti_for_path(path: Path) -> str:
    """Map a local file or directory path to a Uniform Type Identifier."""
    if path.is_dir():
        return "public.folder"
    return EXTENSION_TO_UTI.get(path.suffix.lower(), "public.data")


def _encode_odc_header(
    ino: int,
    mode: int,
    uid: int,
    gid: int,
    nlink: int,
    mtime: int,
    filesize: int,
    namesize: int,
) -> bytes:
    header = (
        f"070707"
        f"{0:06o}"
        f"{ino & 0o777777:06o}"
        f"{mode & 0o777777:06o}"
        f"{uid & 0o777777:06o}"
        f"{gid & 0o777777:06o}"
        f"{nlink & 0o777777:06o}"
        f"{0:06o}"
        f"{mtime & 0o77777777777:011o}"
        f"{namesize & 0o777777:06o}"
        f"{filesize & 0o77777777777:011o}"
    ).encode("ascii")
    assert len(header) == CPIO_ODC_HEADER_LEN
    return header


def _odc_member(arcname: str, ino: int, mode: int, mtime: int, size: int) -> bytes:
    """The header and name of one archive member; its size bytes of data follow."""
    name_bytes = arcname.encode("utf-8") + b"\x00"
    return _encode_odc_header(
        ino=ino, mode=mode, uid=0, gid=0, nlink=2 if stat.S_ISDIR(mode) else 1,
        mtime=max(0, mtime), filesize=size, namesize=len(name_bytes),
    ) + name_bytes


def _write_odc_entry(stream, arcname: str, ino: int, mode: int, mtime: int, data: bytes) -> None:
    stream.write(_odc_member(arcname, ino, mode, mtime, len(data)) + data)


def wire_name(name: str) -> str:
    """A file name as it goes to the peer: names that are not valid UTF-8 get U+FFFD, since
    neither a plist nor a CPIO member name can carry Python's surrogate escapes."""
    return os.fsencode(name).decode("utf-8", "replace")


def share_names(paths: Sequence[Path]) -> list[str]:
    """The top-level name of each path in the archive and the /Ask: "a/x.jpg" and "b/x.jpg" sent
    together become "x.jpg" and "x 2.jpg", or the second would replace the first at the receiver."""
    out: list[str] = []
    used: set[str] = set()
    for raw in paths:
        p = Path(raw)
        name = cand = wire_name(p.name or p.resolve().name)
        stem, dot, suffix = name.rpartition(".")
        if not stem or p.is_dir():
            stem, dot, suffix = name, "", ""
        n = 2
        while cand.casefold() in used:
            cand = f"{stem} {n}{dot}{suffix}"
            n += 1
        used.add(cand.casefold())
        out.append(cand)
    return out


def _archive_members(paths: Sequence[Path]) -> Iterator[tuple[Path, str, os.stat_result]]:
    """(path, member name, stat) of everything to send, each directory before its contents."""
    for raw, name in zip(paths, share_names(paths)):
        path = Path(raw)
        st = path.stat()  # raises FileNotFoundError for a missing path
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ValueError(f"{path.name} is neither a file nor a folder")
        yield path, f"./{name}", st
        if stat.S_ISDIR(st.st_mode):
            for sub in sorted(path.rglob("*")):
                sub_st = sub.lstat()
                if stat.S_ISLNK(sub_st.st_mode) and os.readlink(sub).startswith(HELD_LINK):
                    sub_st = sub.stat()
                if stat.S_ISREG(sub_st.st_mode) or stat.S_ISDIR(sub_st.st_mode):
                    yield sub, f"./{name}/{wire_name(sub.relative_to(path).as_posix())}", sub_st


def check_sendable(paths: Sequence[Path]) -> int:
    """Total bytes of the files in paths; raises before the peer is asked for anything if one
    cannot be sent (the archive format's size field ends at 8 GiB, and it would wrap silently)."""
    total = 0
    for path, _name, st in _archive_members(paths):
        if not stat.S_ISREG(st.st_mode):
            continue
        if st.st_size > CPIO_ODC_MAX_FILE:
            raise ValueError(f"{path.name} is larger than 8 GiB, the most the transfer format can carry")
        total += st.st_size
    return total


def iter_cpio_odc_chunks(paths: Sequence[Path], read_size: int = 0x20000) -> Iterator[bytes]:
    """Stream POSIX odc (070707) CPIO archive bytes directly from disk in O(1) memory."""
    for ino, (path, name, st) in enumerate(_archive_members(paths), 1):
        is_dir = stat.S_ISDIR(st.st_mode)
        size = 0 if is_dir else st.st_size
        if size > CPIO_ODC_MAX_FILE:
            raise ValueError(f"{path.name} is larger than 8 GiB")
        mode = stat.S_IFDIR | 0o755 if is_dir else stat.S_IFREG | (st.st_mode & 0o777 or 0o644)
        yield _odc_member(name, ino, mode, int(st.st_mtime), size)
        if size:
            with path.open("rb", buffering=0) as fh:
                while size > 0:
                    chunk = fh.read(min(read_size, size))
                    if not chunk:
                        raise EOFError(f"file truncated while reading: {path}")
                    size -= len(chunk)
                    yield chunk
    yield _odc_member(CPIO_TRAILER_NAME, 0, 0, 0, 0)


def pack_share_archive(paths: Sequence[Path]) -> bytes:
    """Pack one or more files/directories into a gzipped POSIX odc CPIO archive."""
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        for piece in iter_cpio_odc_chunks(paths):
            gz.write(piece)
    return buf.getvalue()


def _blocks(pieces: Iterable[bytes], size: int) -> Iterator[bytes]:
    """Regroup pieces into blocks of exactly size bytes (the last one shorter), one copy each."""
    parts: list = []
    have = 0
    for piece in pieces:
        view = memoryview(piece)
        while have + len(view) >= size:
            take = size - have
            parts.append(view[:take])
            view = view[take:]
            yield b"".join(parts)
            parts, have = [], 0
        if view:
            parts.append(view)
            have += len(view)
    if have:
        yield b"".join(parts)


class FrameEncoder:
    """Turns blocks of the archive into DVZip frames, spending CPU only where it pays.

    Compressing every block at zlib's default level held a send to one core's 60-70 MB/s, and for
    photos and video that work saved nothing. Now a 4 KiB sample decides whether a block is worth
    compressing (else it goes out stored), and the level follows the link: 1 while compressing is
    what holds the send back, 6 (10-20 % smaller, a third of the speed) while the link is.
    """

    SAMPLE = 4096
    WORTH = 0.94  # a sample that does not get below this goes out stored

    def __init__(self) -> None:
        self.level = 1
        self._busy = 0.0
        self._wait = 0.0
        self._blocks = 0

    def _compressible(self, block: bytes) -> bool:
        if len(block) <= 4 * self.SAMPLE:
            return True
        mid = len(block) // 2
        # The middle, and the end: a block can start with one file's text and end in a photo
        return any(len(zlib.compress(part, 1)) < self.WORTH * self.SAMPLE
                   for part in (block[mid:mid + self.SAMPLE], block[-self.SAMPLE:]))

    def frame(self, block: bytes) -> bytes:
        t0 = time.perf_counter()
        z = zlib.compress(block, self.level) if self._compressible(block) else block
        self._busy += time.perf_counter() - t0
        if len(z) < len(block):
            return len(z).to_bytes(4, "big") + z
        return (len(block) | DVZIP_STORED).to_bytes(4, "big") + block

    def waited(self, seconds: float) -> None:
        """How long the last frame took to go out; every 16 frames this picks the next level."""
        self._wait += seconds
        self._blocks += 1
        if self._blocks < 16:
            return
        # Level 6 takes about three times as long as level 1, so it must fit in the wait
        if self.level == 1 and self._wait > 4 * self._busy:
            self.level = 6
        elif self.level == 6 and self._wait < self._busy:
            self.level = 1
        self._busy = self._wait = 0.0
        self._blocks = 0


def iter_share_archive_frames(
    paths: Sequence[Path],
    chunk: int = 0x20000,
    on_raw: Optional[Callable[[int], None]] = None,
) -> Iterator[bytes]:
    """Stream DVZip frames directly from files on disk (O(1) RAM for multi-GB sends).

    Each frame is a 4-byte big-endian length word + zlib-compressed or stored (bit 31 set)
    128 KiB block of the POSIX odc CPIO stream. on_raw(n) reports each block's size before
    compression, which is what a progress bar counts.
    """
    enc = FrameEncoder()
    for block in _blocks(iter_cpio_odc_chunks(paths, read_size=chunk), chunk):
        frame = enc.frame(block)
        t0 = time.perf_counter()
        yield frame
        enc.waited(time.perf_counter() - t0)
        if on_raw is not None:
            on_raw(len(block))


def total_paths_size(paths: Sequence[Path]) -> int:
    """Total byte size of all regular files in paths (including directory contents)."""
    return sum(st.st_size for _p, _n, st in _archive_members(paths) if stat.S_ISREG(st.st_mode))


def frame_zlib(data: bytes, chunk: int = 0x20000) -> bytes:
    """DVZip as an iPhone sends it: per 128 KiB chunk a 4-byte big-endian length and its zlib
    stream, or, when that would not be smaller, the chunk stored with bit 31 set in the length."""
    out = []
    for off in range(0, len(data), chunk):
        part = data[off:off + chunk]
        z = zlib.compress(part)
        if len(z) < len(part):
            out.append(len(z).to_bytes(4, "big") + z)
        else:
            out.append((len(part) | DVZIP_STORED).to_bytes(4, "big") + part)
    return b"".join(out)


def _sanitize_archive_path(raw_name: str) -> Optional[PurePosixPath]:
    """Validate and normalize an archive member path, rejecting escapes."""
    cleaned = raw_name.strip("\x00")
    if not cleaned or cleaned in (".", "./"):
        return None
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned or cleaned.startswith("/"):
        raise ValueError(f"unsafe archive path: {raw_name!r}")
    parts = [p for p in PurePosixPath(cleaned).parts if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"path traversal rejected: {raw_name!r}")
    return PurePosixPath(*parts)


def _fit_name(name: str) -> str:
    """Shorten a name Linux cannot store. A Mac or iPhone counts 255 characters, Linux 255 bytes,
    so a long Cyrillic, Chinese or emoji name does not fit; the extension stays."""
    raw = name.encode("utf-8")
    if len(raw) <= MAX_NAME_BYTES:
        return name
    stem, dot, suffix = name.rpartition(".")
    tail = (dot + suffix).encode("utf-8")
    if not stem or len(tail) > 32:
        stem, tail = name, b""
    head = stem.encode("utf-8")[:MAX_NAME_BYTES - len(tail)].decode("utf-8", "ignore")
    return head.rstrip() + tail.decode("utf-8")


def _unique_target(base_dir: Path, rel: PurePosixPath) -> Path:
    """Resolve destination path inside base_dir without overwriting existing files."""
    base_resolved = base_dir.resolve()
    parent = (base_dir / Path(*rel.parts[:-1])).resolve()
    if parent != base_resolved and base_resolved not in parent.parents:
        raise ValueError(f"target escapes destination directory: {rel}")
    target = parent / rel.name
    if not os.path.lexists(target):
        return target
    for idx in range(1, 10000):
        cand = parent / f"{target.stem}-{idx}{target.suffix}"
        if not os.path.lexists(cand):
            return cand
    raise RuntimeError(f"too many conflicting filenames for {target.name}")


def ask_wrapper_dirs(files: Sequence[dict]) -> frozenset[str]:
    """Top-level folders of an /Ask's files that exist only to hold one shared file.

    The Ask names a file "IMG_1.JPG" with the FileBomPath "./<folder>/IMG_1.JPG": the user shared
    the file, not the folder, so the folder is not kept. A folder that was itself shared is an entry
    of its own (FileIsDirectory, "./<folder>") or holds several files, and is.
    """
    holds: dict[str, int] = {}
    shared: set[str] = set()
    for f in files:
        if not isinstance(f, dict):
            continue
        parts = [p for p in str(f.get("FileBomPath") or "").split("/") if p not in ("", ".")]
        if not parts or ".." in parts:
            continue
        if f.get("FileIsDirectory"):
            shared.add(parts[0])
        elif len(parts) == 2 and parts[1] == str(f.get("FileName") or ""):
            holds[parts[0]] = holds.get(parts[0], 0) + 1
        elif len(parts) > 1:
            shared.add(parts[0])
    return frozenset(d for d, n in holds.items() if n == 1 and d not in shared)


def ask_size_limit(files: Sequence[dict]) -> int:
    """The most an upload may unpack to. Most senders do not say how big their files are; one that
    does for every file is held to it, with plenty of room for what it converts on the way."""
    total = 0
    for f in files:
        size = f.get("FileSize") if isinstance(f, dict) and not f.get("FileIsDirectory") else None
        if not isinstance(size, int) or size <= 0:
            return DEFAULT_MAX_EXTRACT_BYTES
        total += size
    return min(DEFAULT_MAX_EXTRACT_BYTES, 2 * total + (256 << 20)) if total else DEFAULT_MAX_EXTRACT_BYTES


def settle(part: Path, files: Sequence[Path], dest: Path) -> list[Path]:
    """Move a whole upload out of the folder it was unpacked in, and return where its files are now."""
    part, now = part.resolve(), {}
    for top in sorted(part.iterdir()):
        with _EXTRACT_LOCK:
            now[top.name] = _unique_target(dest, PurePosixPath(top.name))
            top.rename(now[top.name])
    part.rmdir()
    rels = [p.relative_to(part) for p in files]
    empty = set(now) - {r.parts[0] for r in rels}  # folders with no file in them
    return [now[r.parts[0]].joinpath(*r.parts[1:]) for r in rels] + [now[name] for name in sorted(empty)]


def _read_exact(stream: io.BufferedIOBase, n: int) -> bytes:
    buf = stream.read(n)
    if len(buf) != n:
        raise ValueError(f"unexpected EOF in CPIO archive (wanted {n}, got {len(buf)})")
    return buf


def _is_zlib_header(b: bytes) -> bool:
    """RFC 1950 header: deflate, window <= 32 KiB, check bits valid, no dictionary."""
    return (len(b) >= 2 and (b[0] & 0x0F) == 8 and (b[0] >> 4) <= 7
            and not (b[1] & 0x20) and ((b[0] << 8) | b[1]) % 31 == 0)


DVZIP_STORED = 0x80000000  # frame word bit 31: the frame is not compressed


def _looks_framed_zlib(body: bytes) -> bool:
    if len(body) < 6:
        return False
    word = int.from_bytes(body[:4], "big")
    n = word & ~DVZIP_STORED
    if not 0 < n <= len(body) - 4:
        return False
    return bool(word & DVZIP_STORED) or _is_zlib_header(body[4:6])


def _inflate_streams(chunks: Sequence[bytes]) -> bytes:
    """Inflate the concatenation of chunks as one or more back-to-back zlib streams.

    A stream may end inside a chunk (the rest starts the next stream) or run
    across chunks, so independently compressed frames and one stream split into
    frames both decode.
    """
    out: list[bytes] = []
    d = None  # the zlib stream being inflated
    for chunk in chunks:
        data = chunk
        while data:
            if d is None or d.eof:
                if not _is_zlib_header(data):
                    raise ValueError(f"no zlib header where a stream starts: {data[:4].hex()}")
                d = zlib.decompressobj()
            out.append(d.decompress(data))
            data = d.unused_data if d.eof else b""
    if d is not None and not d.eof:
        out.append(d.flush())
    return b"".join(out)


def _unframe(body: bytes) -> list[tuple[bool, bytes]]:
    """Split DVZip frames into (stored, bytes); a zero length ends the sequence."""
    frames: list[tuple[bool, bytes]] = []
    off = 0
    while off < len(body):
        if off + 4 > len(body):
            raise ValueError(f"truncated frame length at {off}")
        word = int.from_bytes(body[off:off + 4], "big")
        stored, n = bool(word & DVZIP_STORED), word & ~DVZIP_STORED
        off += 4
        if n == 0:
            break
        if off + n > len(body):
            raise ValueError(f"frame at {off - 4} wants {n} bytes, {len(body) - off} left")
        frames.append((stored, body[off:off + n]))
        off += n
    return frames


def _inflate_frames(frames: Sequence[tuple[bool, bytes]]) -> bytes:
    """Stored frames as they are; runs of compressed frames through _inflate_streams."""
    out: list[bytes] = []
    run: list[bytes] = []
    for stored, data in frames:
        if stored:
            if run:
                out.append(_inflate_streams(run))
                run = []
            out.append(data)
        else:
            run.append(data)
    if run:
        out.append(_inflate_streams(run))
    return b"".join(out)


def decode_upload_body(body: bytes, content_encoding: str = "") -> bytes:
    """Undo an upload's compression and return the archive bytes (CPIO)."""
    enc = content_encoding.strip().lower()
    if enc in ("gzip", "x-gzip"):
        body = gzip.decompress(body)
    elif enc == "deflate":
        body = (_inflate_streams([body]) if _is_zlib_header(body)
                else zlib.decompress(body, -zlib.MAX_WBITS))
    if body[:2] == b"\x1f\x8b":
        return gzip.decompress(body)
    if _looks_framed_zlib(body):
        return _inflate_frames(_unframe(body))
    if _is_zlib_header(body) and body[:6] not in (CPIO_ODC_MAGIC,) + CPIO_NEWC_MAGICS:
        return _inflate_streams([body])
    return body


def _cpio_entries(stream: io.BytesIO):
    """Yield (mode, name, size, data padding) per odc or newc member; the caller reads the data."""
    while True:
        magic = _read_exact(stream, 6)
        if magic == CPIO_ODC_MAGIC:
            hdr = magic + _read_exact(stream, CPIO_ODC_HEADER_LEN - 6)
            mode = _number(hdr[18:24], 8)
            namesize = _number(hdr[59:65], 8)
            filesize = _number(hdr[65:76], 8)
            pad_name = pad_data = 0
        elif magic in CPIO_NEWC_MAGICS:
            hdr = magic + _read_exact(stream, CPIO_NEWC_HEADER_LEN - 6)
            mode = _number(hdr[14:22], 16)
            filesize = _number(hdr[54:62], 16)
            namesize = _number(hdr[94:102], 16)
            pad_name = (4 - (CPIO_NEWC_HEADER_LEN + namesize) % 4) % 4
            pad_data = (4 - filesize % 4) % 4
        else:
            raise ValueError(f"unsupported CPIO magic: {magic!r}")
        if namesize == 0 or namesize > 4096:
            raise ValueError(f"invalid CPIO filename length: {namesize}")
        name = _read_exact(stream, namesize).rstrip(b"\x00").decode("utf-8", errors="strict")
        _read_exact(stream, pad_name)
        yield mode, name, filesize, pad_data


def upload_archive_complete(body: bytes, content_encoding: str = "") -> bool:
    """Whether the upload body so far already holds the whole archive, up to its CPIO trailer.

    A sender can stop after its last data and hold back the end of the chunked body (J815
    run 20261128-143609: an iPhone and the M4, every byte ACKed, no end chunk for 23-75 s, the
    sender then gave up), so the receiver checks this when the body stops arriving.
    """
    if not body:
        return False
    try:
        stream = io.BytesIO(decode_upload_body(body, content_encoding))
        for _mode, name, filesize, pad_data in _cpio_entries(stream):
            if name == CPIO_TRAILER_NAME:
                return True
            _read_exact(stream, filesize + pad_data)
    except (ValueError, EOFError, OSError, zlib.error, UnicodeDecodeError):
        return False
    return False


def extract_share_archive(
    archive_bytes: bytes,
    dest_dir: Path,
    max_total_bytes: int = DEFAULT_MAX_EXTRACT_BYTES,
) -> list[Path]:
    """Extract a gzipped, DVZip-framed, or plain POSIX odc/newc CPIO archive safely into dest_dir."""
    ext = StreamingArchiveExtractor(dest_dir, max_total_bytes=max_total_bytes)
    try:
        ext.feed(archive_bytes)
        return ext.finish()
    except Exception:
        ext.abort()
        raise


def _number(field: bytes, base: int) -> int:
    """A number in a header. int() alone would take "1_0", "+1" and " 1" as well: signs of damage."""
    if not field.isalnum():
        raise ValueError(f"not a number in the archive: {field!r}")
    return int(field, base)


class StreamingArchiveExtractor:
    """Incremental O(1)-RAM decoder & extractor for gzip / DVZip / zlib / raw CPIO uploads.

    Detects the CPIO ``TRAILER!!!`` entry the instant its bytes arrive on the wire,
    avoiding full-body buffering and repeated decompression scans on large files.
    """

    def __init__(
        self,
        dest_dir: Path,
        content_encoding: str = "",
        max_total_bytes: int = DEFAULT_MAX_EXTRACT_BYTES,
        on_progress: Optional[Callable[[int], None]] = None,
        wrapper_dirs: Iterable[str] = (),
    ) -> None:
        self.dest_dir = Path(dest_dir)
        self.dest_dir.mkdir(parents=True, exist_ok=True)
        self._dest_resolved = self.dest_dir.resolve()
        self.content_encoding = content_encoding.strip().lower()
        self.max_total_bytes = max_total_bytes
        # on_progress(n): bytes of the files so far, which is what the offer's total counts too
        self.on_progress = on_progress
        self.wrapper_dirs = frozenset(wrapper_dirs)

        self.wire_bytes = 0
        self.extracted_bytes = 0
        self.extracted: list[Path] = []
        self.complete = False
        self._top_dir_remap: dict[str, Path] = {}
        self._made_files: list[Path] = []
        self._made_dirs: list[Path] = []
        self._dir_times: dict[Path, int] = {}
        self._links = 0

        # Outer HTTP Content-Encoding decompressor (if header specifies gzip/deflate).
        self._outer_dec = None
        if self.content_encoding in ("gzip", "x-gzip"):
            self._outer_dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif self.content_encoding == "deflate":
            self._outer_dec = "detect_deflate"

        # Inner archive transport format detector: None | "gzip" | "dvzip" | "zlib" | "raw"
        self._mode: Optional[str] = None
        self._probe_buf = bytearray()
        self._inner_dec = None
        self._dv_buf = bytearray()
        self._dv_remaining = 0
        self._dv_stored = False
        self._dv_zlib = None
        self._dv_zlib_pend = bytearray()
        self._dv_done = False

        # Incremental CPIO parser state.
        self._cpio_buf = bytearray()
        self._cpio_state = "magic"  # magic | hdr | name | pad_name | data | pad_data | done
        self._cpio_magic = b""
        self._cpio_mode = 0
        self._cpio_mtime = 0
        self._cpio_namesize = 0
        self._cpio_filesize = 0
        self._cpio_pad_name = 0
        self._cpio_pad_data = 0
        self._cpio_data_rem = 0
        self._cur_fh: Optional[io.BufferedWriter] = None
        self._cur_target: Optional[Path] = None
        self._cur_skip = False
        self._aborted = False

    def feed(self, data: bytes) -> bool:
        """Feed a chunk of raw HTTP/H3 body bytes. Returns True once TRAILER!!! is reached."""
        if not data or self.complete or self._aborted:
            return self.complete
        self.wire_bytes += len(data)
        if self._outer_dec == "detect_deflate":
            self._probe_buf.extend(data)
            if len(self._probe_buf) < 2:
                return self.complete
            raw_probe = bytes(self._probe_buf)
            self._probe_buf.clear()
            wbits = zlib.MAX_WBITS if _is_zlib_header(raw_probe) else -zlib.MAX_WBITS
            self._outer_dec = zlib.decompressobj(wbits)
            data = self._outer_dec.decompress(raw_probe)
        elif self._outer_dec is not None:
            data = self._outer_dec.decompress(data)
        if data:
            self._feed_inner(data)
        if self.on_progress is not None:
            self.on_progress(self.extracted_bytes)
        return self.complete

    def _feed_inner(self, data: bytes) -> None:
        if self._mode is None:
            self._probe_buf.extend(data)
            if len(self._probe_buf) < 6:
                return
            head = bytes(self._probe_buf)
            self._probe_buf.clear()
            if head[:2] == b"\x1f\x8b":
                self._mode = "gzip"
                self._inner_dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            elif head[:6] in (CPIO_ODC_MAGIC,) + CPIO_NEWC_MAGICS:
                self._mode = "raw"
            elif self._looks_dvzip_head(head):
                self._mode = "dvzip"
            elif _is_zlib_header(head):
                self._mode = "zlib"
                self._inner_dec = zlib.decompressobj()
            else:
                self._mode = "raw"
            data = head

        if self._mode == "raw":
            self._feed_cpio(data)
        elif self._mode == "gzip":
            assert self._inner_dec is not None
            out = self._inner_dec.decompress(data)
            if out:
                self._feed_cpio(out)
        elif self._mode == "zlib":
            self._feed_zlib_streams(data)
        elif self._mode == "dvzip":
            self._feed_dvzip(data)

    @staticmethod
    def _looks_dvzip_head(head: bytes) -> bool:
        if len(head) < 6:
            return False
        word = int.from_bytes(head[:4], "big")
        n = word & ~DVZIP_STORED
        if n == 0 or n > 64 * 1024 * 1024:
            return False
        return bool(word & DVZIP_STORED) or _is_zlib_header(head[4:6])

    def _feed_zlib_streams(self, data: bytes) -> None:
        if self._probe_buf:
            cur = bytes(self._probe_buf) + data
            self._probe_buf.clear()
        else:
            cur = data
        while cur and not self.complete:
            if self._inner_dec is None or self._inner_dec.eof:
                if len(cur) < 2:
                    self._probe_buf.extend(cur)
                    return
                if not _is_zlib_header(cur):
                    raise ValueError(f"no zlib header where a stream starts: {cur[:4].hex()}")
                self._inner_dec = zlib.decompressobj()
            out = self._inner_dec.decompress(cur)
            if out:
                self._feed_cpio(out)
            cur = self._inner_dec.unused_data if self._inner_dec.eof else b""

    def _feed_dvzip(self, data: bytes) -> None:
        if self._dv_done:
            return
        self._dv_buf.extend(data)
        while not self.complete and not self._dv_done:
            if self._dv_remaining == 0:
                if len(self._dv_buf) < 4:
                    return
                word = int.from_bytes(self._dv_buf[:4], "big")
                del self._dv_buf[:4]
                stored = bool(word & DVZIP_STORED)
                n = word & ~DVZIP_STORED
                if n == 0:
                    self._flush_dv_zlib()
                    self._dv_done = True
                    return
                if stored:
                    self._flush_dv_zlib()
                self._dv_stored = stored
                self._dv_remaining = n
            if not self._dv_buf:
                return
            take = min(self._dv_remaining, len(self._dv_buf))
            piece = bytes(self._dv_buf[:take])
            del self._dv_buf[:take]
            self._dv_remaining -= take
            if self._dv_stored:
                self._feed_cpio(piece)
            else:
                self._feed_dv_zlib(piece)

    def _feed_dv_zlib(self, data: bytes) -> None:
        if self._dv_zlib_pend:
            cur = bytes(self._dv_zlib_pend) + data
            self._dv_zlib_pend.clear()
        else:
            cur = data
        while cur and not self.complete:
            if self._dv_zlib is None or self._dv_zlib.eof:
                if len(cur) < 2:
                    self._dv_zlib_pend.extend(cur)
                    return
                if not _is_zlib_header(cur):
                    raise ValueError(f"no zlib header in DVZip frame: {cur[:4].hex()}")
                self._dv_zlib = zlib.decompressobj()
            out = self._dv_zlib.decompress(cur)
            if out:
                self._feed_cpio(out)
            cur = self._dv_zlib.unused_data if self._dv_zlib.eof else b""

    def _flush_dv_zlib(self) -> None:
        self._dv_zlib_pend.clear()
        if self._dv_zlib is not None:
            if not self._dv_zlib.eof:
                tail = self._dv_zlib.flush()
                if tail and not self.complete:
                    self._feed_cpio(tail)
            self._dv_zlib = None

    def _feed_cpio(self, data: bytes) -> None:
        if not data or self.complete:
            return
        # Fast path: while streaming file data, write directly to disk without copying through _cpio_buf.
        mv = memoryview(data)
        pos = 0
        total = len(data)
        while pos < total and not self.complete:
            if self._cpio_state == "data":
                take = min(self._cpio_data_rem, total - pos)
                chunk = mv[pos : pos + take]
                pos += take
                self._cpio_data_rem -= take
                if not self._cur_skip and self._cur_fh is not None:
                    self._cur_fh.write(chunk)
                    self.extracted_bytes += take
                if self._cpio_data_rem == 0:
                    if self._cur_fh is not None:
                        self._end_file()
                    self._cpio_state = "pad_data" if self._cpio_pad_data else "magic"
                continue

            if self._cpio_state == "pad_data":
                take = min(self._cpio_pad_data, total - pos)
                pos += take
                self._cpio_pad_data -= take
                if self._cpio_pad_data == 0:
                    self._cpio_state = "magic"
                continue

            if self._cpio_state == "pad_name":
                take = min(self._cpio_pad_name, total - pos)
                pos += take
                self._cpio_pad_name -= take
                if self._cpio_pad_name == 0:
                    self._begin_entry_data()
                continue

            # Header / magic / name states need contiguous bytes in _cpio_buf.
            if self._cpio_state == "magic":
                need = 6 - len(self._cpio_buf)
                take = min(need, total - pos)
                self._cpio_buf.extend(mv[pos : pos + take])
                pos += take
                if len(self._cpio_buf) < 6:
                    return
                magic = bytes(self._cpio_buf)
                self._cpio_buf.clear()
                if magic != CPIO_ODC_MAGIC and magic not in CPIO_NEWC_MAGICS:
                    raise ValueError(f"unsupported CPIO magic: {magic!r}")
                self._cpio_magic = magic
                self._cpio_state = "hdr"
                continue

            if self._cpio_state == "hdr":
                hdr_rest = (CPIO_ODC_HEADER_LEN if self._cpio_magic == CPIO_ODC_MAGIC
                            else CPIO_NEWC_HEADER_LEN) - 6
                need = hdr_rest - len(self._cpio_buf)
                take = min(need, total - pos)
                self._cpio_buf.extend(mv[pos : pos + take])
                pos += take
                if len(self._cpio_buf) < hdr_rest:
                    return
                hdr = self._cpio_magic + bytes(self._cpio_buf)
                self._cpio_buf.clear()
                if self._cpio_magic == CPIO_ODC_MAGIC:
                    self._cpio_mode = _number(hdr[18:24], 8)
                    self._cpio_mtime = _number(hdr[48:59], 8)
                    self._cpio_namesize = _number(hdr[59:65], 8)
                    self._cpio_filesize = _number(hdr[65:76], 8)
                    self._cpio_pad_name = 0
                    self._cpio_pad_data = 0
                else:
                    self._cpio_mode = _number(hdr[14:22], 16)
                    self._cpio_mtime = _number(hdr[46:54], 16)
                    self._cpio_filesize = _number(hdr[54:62], 16)
                    self._cpio_namesize = _number(hdr[94:102], 16)
                    self._cpio_pad_name = (4 - (CPIO_NEWC_HEADER_LEN + self._cpio_namesize) % 4) % 4
                    self._cpio_pad_data = (4 - self._cpio_filesize % 4) % 4
                if self._cpio_namesize == 0 or self._cpio_namesize > 4096:
                    raise ValueError(f"invalid CPIO filename length: {self._cpio_namesize}")
                if self.extracted_bytes + self._cpio_filesize > self.max_total_bytes:
                    raise ValueError("archive exceeds maximum allowed extraction size")
                self._cpio_state = "name"
                continue

            if self._cpio_state == "name":
                need = self._cpio_namesize - len(self._cpio_buf)
                take = min(need, total - pos)
                self._cpio_buf.extend(mv[pos : pos + take])
                pos += take
                if len(self._cpio_buf) < self._cpio_namesize:
                    return
                name_raw = bytes(self._cpio_buf).rstrip(b"\x00").decode("utf-8", errors="strict")
                self._cpio_buf.clear()
                self._prepare_entry(name_raw)
                if self.complete:
                    return
                if self._cpio_pad_name:
                    self._cpio_state = "pad_name"
                else:
                    self._begin_entry_data()
                continue

    def _prepare_entry(self, name_raw: str) -> None:
        self._cur_skip = True
        self._cur_target = None
        if name_raw == CPIO_TRAILER_NAME:
            self.complete = True
            self._cpio_state = "done"
            return

        rel = _sanitize_archive_path(name_raw)
        if rel is None:
            return
        if rel.name.startswith("._"):
            # AppleDouble companion (resource fork, extended attributes)
            return
        if SENDER_WRAPPER_DIR.fullmatch(rel.parts[0]) or rel.parts[0] in self.wrapper_dirs:
            if len(rel.parts) == 1:
                return
            rel = PurePosixPath(*rel.parts[1:])
        rel = PurePosixPath(*(_fit_name(part) for part in rel.parts))

        mode = self._cpio_mode
        if stat.S_ISLNK(mode):
            # Could point anywhere here, and we send none either; the rest of the folder is fine
            self._links += 1
            return
        if stat.S_ISFIFO(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
            raise ValueError(f"special file type rejected: {name_raw!r}")

        if stat.S_ISDIR(mode):
            folder = self._place(rel)
            self._make_dirs(folder)
            self._dir_times[folder] = self._cpio_mtime
        elif stat.S_ISREG(mode) or stat.S_IFMT(mode) == 0:  # without a type it is a file
            self._check_space(self._cpio_filesize)
            with _EXTRACT_LOCK:
                target = _unique_target(self.dest_dir, self._place(rel).relative_to(self._dest_resolved))
                self._make_dirs(target.parent)
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            self._cur_fh = os.fdopen(fd, "wb", buffering=_WRITE_BUFFER)
            self._cur_target = target
            self._made_files.append(target)
            self._cur_skip = False

    def _place(self, rel: PurePosixPath) -> Path:
        """Where a member goes: a folder whose name is taken becomes "folder-1" for all its files."""
        if len(rel.parts) == 1 and not stat.S_ISDIR(self._cpio_mode):
            return self._dest_resolved / rel.name
        top = rel.parts[0]
        root = self._top_dir_remap.get(top)
        if root is None:
            with _EXTRACT_LOCK:
                root = _unique_target(self.dest_dir, PurePosixPath(top))
                self._make_dirs(root)
            self._top_dir_remap[top] = root
        path = root.joinpath(*rel.parts[1:])
        if self._dest_resolved not in path.resolve().parents:
            raise ValueError(f"path escapes destination: {rel}")
        return path

    def _make_dirs(self, path: Path) -> None:
        missing = []
        while path != self._dest_resolved and not path.exists():
            missing.append(path)
            path = path.parent
        for d in reversed(missing):
            d.mkdir(exist_ok=True)
            self._made_dirs.append(d)

    def _check_space(self, size: int) -> None:
        if size < 1 << 20:
            return
        vfs = os.statvfs(self.dest_dir)
        free = vfs.f_bavail * vfs.f_frsize
        reserve = min(DISK_RESERVE, vfs.f_blocks * vfs.f_frsize // 20)
        if size + reserve > free:
            raise OSError(errno.ENOSPC, f"not enough disk space: the file needs {size / 1e6:.0f} MB, "
                          f"{max(0, free - reserve) / 1e6:.0f} MB can be used")

    def _end_file(self) -> None:
        """The current file is complete: it gets the date it had on the other device."""
        self._cur_fh.flush()
        self._set_time(self._cur_fh.fileno(), self._cpio_mtime)
        self._cur_fh.close()
        self._cur_fh = None
        self.extracted.append(self._cur_target)
        self._cur_target = None

    @staticmethod
    def _set_time(what: Union[int, Path], mtime: int) -> None:
        if not 0 < mtime <= time.time() + 86400:  # none, or a clock that is wrong
            return
        try:
            os.utime(what, (mtime, mtime))
        except OSError as exc:
            LOG.debug("date of %s not set: %s", what, exc)

    def _begin_entry_data(self) -> None:
        self._cpio_data_rem = self._cpio_filesize
        if not self._cur_skip and self._cur_target is not None:
            if self._cpio_data_rem == 0:
                self._end_file()
                self._cpio_state = "pad_data" if self._cpio_pad_data else "magic"
                return
        if self._cpio_data_rem > 0:
            self._cpio_state = "data"
        else:
            self._cpio_state = "pad_data" if self._cpio_pad_data else "magic"

    def finish(self) -> list[Path]:
        """Flush decompressors and return extracted paths; raises if archive is incomplete."""
        if not self.complete:
            if self._outer_dec is not None and self._outer_dec != "detect_deflate":
                tail = self._outer_dec.flush()
                if tail:
                    self._feed_inner(tail)
            if self._probe_buf and self._mode is None:
                # Tiny archive < 6 bytes
                head = bytes(self._probe_buf)
                self._probe_buf.clear()
                self._mode = "raw"
                self._feed_cpio(head)
            if self._mode == "gzip" and self._inner_dec is not None and not self._inner_dec.eof:
                tail = self._inner_dec.flush()
                if tail:
                    self._feed_cpio(tail)
            elif self._mode == "zlib" and self._inner_dec is not None and not self._inner_dec.eof:
                tail = self._inner_dec.flush()
                if tail:
                    self._feed_cpio(tail)
            elif self._mode == "dvzip":
                if self._dv_remaining > 0:
                    raise ValueError(f"truncated DVZip frame ({self._dv_remaining} bytes left)")
                self._flush_dv_zlib()
        if not self.complete:
            raise ValueError("unexpected EOF in CPIO archive (missing TRAILER!!!)")
        for folder, mtime in self._dir_times.items():  # now that nothing more is put into them
            self._set_time(folder, mtime)
        if self._links:
            LOG.warning("%d symbolic links in what came were left out", self._links)
        return list(self.extracted)

    def abort(self) -> None:
        """Failed or cancelled: remove everything this archive left behind."""
        self._aborted = True
        if self._cur_fh is not None:
            try:
                self._cur_fh.close()
            except OSError:
                pass
            self._cur_fh = None
        self._cur_target = None
        self.extracted.clear()
        for path in self._made_files:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        for path in reversed(self._made_dirs):
            try:
                path.rmdir()  # only if empty: someone else's file may be in it by now
            except OSError:
                pass
        self._made_files.clear()
        self._made_dirs.clear()
