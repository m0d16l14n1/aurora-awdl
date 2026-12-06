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

import gzip
import io
import os
import re
import threading
import zlib
from pathlib import Path, PurePosixPath
import stat
from typing import Callable, Iterator, Optional, Sequence

_EXTRACT_LOCK = threading.Lock()

CPIO_ODC_MAGIC = b"070707"
CPIO_ODC_HEADER_LEN = 76
CPIO_NEWC_MAGICS = (b"070701", b"070702")
CPIO_NEWC_HEADER_LEN = 110
CPIO_TRAILER_NAME = "TRAILER!!!"
DEFAULT_MAX_EXTRACT_BYTES = 64 * 1024 * 1024 * 1024  # 64 GiB
# Top-level folder an iPhone wraps some shared files in (seen in the Ask's FileBomPath:
# "./NSIRD_AirDrop_<6 chars>/<file>"). The files are kept, the folder is not.
SENDER_WRAPPER_DIR = re.compile(r"NSIRD_[A-Za-z0-9_]+")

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


def _write_odc_entry(
    stream: io.BufferedIOBase,
    arcname: str,
    ino: int,
    mode: int,
    mtime: int,
    data: bytes,
) -> None:
    name_bytes = arcname.encode("utf-8") + b"\x00"
    hdr = _encode_odc_header(
        ino=ino,
        mode=mode,
        uid=0,
        gid=0,
        nlink=2 if stat.S_ISDIR(mode) else 1,
        mtime=mtime,
        filesize=len(data),
        namesize=len(name_bytes),
    )
    stream.write(hdr)
    stream.write(name_bytes)
    if data:
        stream.write(data)


def pack_share_archive(paths: Sequence[Path]) -> bytes:
    """Pack one or more files/directories into a gzipped POSIX odc CPIO archive."""
    buf = io.BytesIO()
    ino = 1
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        for raw_path in paths:
            path = Path(raw_path)
            if not path.exists():
                raise FileNotFoundError(str(path))
            st = path.stat()
            if path.is_dir():
                root_name = path.name
                _write_odc_entry(
                    gz,
                    f"./{root_name}",
                    ino,
                    stat.S_IFDIR | 0o755,
                    int(st.st_mtime),
                    b"",
                )
                ino += 1
                for sub in sorted(path.rglob("*")):
                    if sub.is_symlink():
                        continue
                    rel = sub.relative_to(path.parent).as_posix()
                    sub_st = sub.stat()
                    if sub.is_dir():
                        _write_odc_entry(
                            gz,
                            f"./{rel}",
                            ino,
                            stat.S_IFDIR | 0o755,
                            int(sub_st.st_mtime),
                            b"",
                        )
                    elif sub.is_file():
                        _write_odc_entry(
                            gz,
                            f"./{rel}",
                            ino,
                            stat.S_IFREG | (sub_st.st_mode & 0o777 or 0o644),
                            int(sub_st.st_mtime),
                            sub.read_bytes(),
                        )
                    ino += 1
            elif path.is_file():
                _write_odc_entry(
                    gz,
                    f"./{path.name}",
                    ino,
                    stat.S_IFREG | (st.st_mode & 0o777 or 0o644),
                    int(st.st_mtime),
                    path.read_bytes(),
                )
                ino += 1
        _write_odc_entry(gz, CPIO_TRAILER_NAME, 0, 0, 0, b"")
    return buf.getvalue()


def iter_cpio_odc_chunks(paths: Sequence[Path], read_size: int = 0x20000) -> Iterator[bytes]:
    """Stream POSIX odc (070707) CPIO archive bytes directly from disk in O(1) memory."""
    ino = 1
    for raw_path in paths:
        path = Path(raw_path)
        if not path.exists():
            raise FileNotFoundError(str(path))
        st = path.stat()
        if path.is_dir():
            root_name = path.name
            name_bytes = f"./{root_name}".encode("utf-8") + b"\x00"
            yield _encode_odc_header(
                ino=ino, mode=stat.S_IFDIR | 0o755, uid=0, gid=0,
                nlink=2, mtime=int(st.st_mtime), filesize=0, namesize=len(name_bytes),
            ) + name_bytes
            ino += 1
            for sub in sorted(path.rglob("*")):
                if sub.is_symlink():
                    continue
                rel = sub.relative_to(path.parent).as_posix()
                sub_st = sub.stat()
                sub_name = f"./{rel}".encode("utf-8") + b"\x00"
                if sub.is_dir():
                    yield _encode_odc_header(
                        ino=ino, mode=stat.S_IFDIR | 0o755, uid=0, gid=0,
                        nlink=2, mtime=int(sub_st.st_mtime), filesize=0, namesize=len(sub_name),
                    ) + sub_name
                elif sub.is_file():
                    yield _encode_odc_header(
                        ino=ino, mode=stat.S_IFREG | (sub_st.st_mode & 0o777 or 0o644),
                        uid=0, gid=0, nlink=1, mtime=int(sub_st.st_mtime),
                        filesize=sub_st.st_size, namesize=len(sub_name),
                    ) + sub_name
                    with sub.open("rb") as fh:
                        rem = sub_st.st_size
                        while rem > 0:
                            chunk = fh.read(min(read_size, rem))
                            if not chunk:
                                raise EOFError(f"file truncated while reading: {sub}")
                            rem -= len(chunk)
                            yield chunk
                ino += 1
        elif path.is_file():
            name_bytes = f"./{path.name}".encode("utf-8") + b"\x00"
            yield _encode_odc_header(
                ino=ino, mode=stat.S_IFREG | (st.st_mode & 0o777 or 0o644),
                uid=0, gid=0, nlink=1, mtime=int(st.st_mtime),
                filesize=st.st_size, namesize=len(name_bytes),
            ) + name_bytes
            with path.open("rb") as fh:
                rem = st.st_size
                while rem > 0:
                    chunk = fh.read(min(read_size, rem))
                    if not chunk:
                        raise EOFError(f"file truncated while reading: {path}")
                    rem -= len(chunk)
                    yield chunk
            ino += 1
    trailer_name = CPIO_TRAILER_NAME.encode("utf-8") + b"\x00"
    yield _encode_odc_header(
        ino=0, mode=0, uid=0, gid=0, nlink=1, mtime=0, filesize=0, namesize=len(trailer_name),
    ) + trailer_name


def iter_share_archive_frames(paths: Sequence[Path], chunk: int = 0x20000) -> Iterator[bytes]:
    """Stream DVZip frames directly from files on disk (O(1) RAM for multi-GB sends).

    Each frame is a 4-byte big-endian length word + zlib-compressed or stored (bit 31 set)
    128 KiB block of the POSIX odc CPIO stream.
    """
    buf = bytearray()
    for piece in iter_cpio_odc_chunks(paths, read_size=chunk):
        buf.extend(piece)
        while len(buf) >= chunk:
            part = bytes(buf[:chunk])
            del buf[:chunk]
            z = zlib.compress(part)
            if len(z) < len(part):
                yield len(z).to_bytes(4, "big") + z
            else:
                yield (len(part) | DVZIP_STORED).to_bytes(4, "big") + part
    if buf:
        part = bytes(buf)
        z = zlib.compress(part)
        if len(z) < len(part):
            yield len(z).to_bytes(4, "big") + z
        else:
            yield (len(part) | DVZIP_STORED).to_bytes(4, "big") + part


def total_paths_size(paths: Sequence[Path]) -> int:
    """Total byte size of all regular files in paths (including directory contents)."""
    total = 0
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            total += p.stat().st_size
        elif p.is_dir():
            for sub in p.rglob("*"):
                if not sub.is_symlink() and sub.is_file():
                    total += sub.stat().st_size
    return total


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
    if not cleaned or cleaned.startswith("/") or "\\" in cleaned:
        raise ValueError(f"unsafe archive path: {raw_name!r}")
    parts = [p for p in PurePosixPath(cleaned).parts if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"path traversal rejected: {raw_name!r}")
    return PurePosixPath(*parts)


def _unique_target(base_dir: Path, rel: PurePosixPath) -> Path:
    """Resolve destination path inside base_dir without overwriting existing files."""
    target = (base_dir / Path(*rel.parts)).resolve()
    base_resolved = base_dir.resolve()
    if target != base_resolved and base_resolved not in target.parents:
        raise ValueError(f"target escapes destination directory: {rel}")
    if not target.exists():
        return target
    stem = target.stem
    suffix = target.suffix
    parent = target.parent
    for idx in range(1, 10000):
        cand = parent / f"{stem}-{idx}{suffix}"
        if not cand.exists():
            return cand
    raise RuntimeError(f"too many conflicting filenames for {target.name}")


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
            mode = int(hdr[18:24].decode("ascii"), 8)
            namesize = int(hdr[59:65].decode("ascii"), 8)
            filesize = int(hdr[65:76].decode("ascii"), 8)
            pad_name = pad_data = 0
        elif magic in CPIO_NEWC_MAGICS:
            hdr = magic + _read_exact(stream, CPIO_NEWC_HEADER_LEN - 6)
            mode = int(hdr[14:22].decode("ascii"), 16)
            filesize = int(hdr[54:62].decode("ascii"), 16)
            namesize = int(hdr[94:102].decode("ascii"), 16)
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
    ) -> None:
        self.dest_dir = Path(dest_dir)
        self.dest_dir.mkdir(parents=True, exist_ok=True)
        self._dest_resolved = self.dest_dir.resolve()
        self.content_encoding = content_encoding.strip().lower()
        self.max_total_bytes = max_total_bytes
        self.on_progress = on_progress

        self.wire_bytes = 0
        self.extracted_bytes = 0
        self.extracted: list[Path] = []
        self.complete = False
        self._top_dir_remap: dict[str, Path] = {}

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
            self.on_progress(self.wire_bytes)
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
                        self._cur_fh.close()
                        self._cur_fh = None
                        if self._cur_target is not None:
                            self.extracted.append(self._cur_target)
                            self._cur_target = None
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
                    self._cpio_mode = int(hdr[18:24].decode("ascii"), 8)
                    self._cpio_namesize = int(hdr[59:65].decode("ascii"), 8)
                    self._cpio_filesize = int(hdr[65:76].decode("ascii"), 8)
                    self._cpio_pad_name = 0
                    self._cpio_pad_data = 0
                else:
                    self._cpio_mode = int(hdr[14:22].decode("ascii"), 16)
                    self._cpio_filesize = int(hdr[54:62].decode("ascii"), 16)
                    self._cpio_namesize = int(hdr[94:102].decode("ascii"), 16)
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
        if SENDER_WRAPPER_DIR.fullmatch(rel.parts[0]):
            if len(rel.parts) == 1:
                return
            rel = PurePosixPath(*rel.parts[1:])

        mode = self._cpio_mode
        if stat.S_ISLNK(mode) or stat.S_ISFIFO(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
            raise ValueError(f"special file type rejected: {name_raw!r}")

        top = rel.parts[0]
        if stat.S_ISDIR(mode):
            if len(rel.parts) == 1:
                with _EXTRACT_LOCK:
                    dir_path = _unique_target(self.dest_dir, rel)
                    dir_path.mkdir(parents=True, exist_ok=True)
                self._top_dir_remap[top] = dir_path
            else:
                root = self._top_dir_remap.get(top, self.dest_dir / top)
                sub_path = (root / Path(*rel.parts[1:])).resolve()
                if self._dest_resolved not in sub_path.parents:
                    raise ValueError(f"directory escapes destination: {rel}")
                sub_path.mkdir(parents=True, exist_ok=True)
            return

        if stat.S_ISREG(mode) or mode == 0:
            if len(rel.parts) > 1 and top in self._top_dir_remap:
                target = (self._top_dir_remap[top] / Path(*rel.parts[1:])).resolve()
                if self._dest_resolved not in target.parents:
                    raise ValueError(f"file escapes destination: {rel}")
                target.parent.mkdir(parents=True, exist_ok=True)
                self._cur_fh = target.open("wb")
            elif len(rel.parts) == 1:
                with _EXTRACT_LOCK:
                    target = _unique_target(self.dest_dir, rel)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                    self._cur_fh = os.fdopen(fd, "wb")
            else:
                target = (self.dest_dir / Path(*rel.parts)).resolve()
                if self._dest_resolved not in target.parents:
                    raise ValueError(f"file escapes destination: {rel}")
                target.parent.mkdir(parents=True, exist_ok=True)
                self._cur_fh = target.open("wb")
            self._cur_target = target
            self._cur_skip = False

    def _begin_entry_data(self) -> None:
        self._cpio_data_rem = self._cpio_filesize
        if not self._cur_skip and self._cur_target is not None:
            if self._cur_fh is None:
                self._cur_fh = self._cur_target.open("wb")
            if self._cpio_data_rem == 0:
                self._cur_fh.close()
                self._cur_fh = None
                self.extracted.append(self._cur_target)
                self._cur_target = None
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
        return list(self.extracted)

    def abort(self) -> None:
        """Close and remove any partial file being written on failure/cancel."""
        self._aborted = True
        if self._cur_fh is not None:
            try:
                self._cur_fh.close()
            except OSError:
                pass
            self._cur_fh = None
        if self._cur_target is not None:
            try:
                self._cur_target.unlink(missing_ok=True)
            except OSError:
                pass
            self._cur_target = None
