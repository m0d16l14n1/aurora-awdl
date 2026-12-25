# SPDX-License-Identifier: GPL-2.0-only
"""One incoming /Upload, whatever carries it: HTTPS (http_proto) and HTTP/3 (quic) share this.

- UploadGrants: only an accepted /Ask lets a sender's /Upload in.
- IncomingUpload: the body on its way to disk, and the receiver's hooks. However it ends (whole,
  broken, cancelled, the connection gone while we answer), the hooks hear it exactly once, and an
  upload that failed leaves nothing behind.

The receiver context ("ctx") is any object with receive_dir and, optionally, keep_failed_dir and the
hooks on_upload_start(id, remote, total, cancel, ask), on_upload_progress(id, remote, done, total),
on_received(paths), on_received_upload(id, paths, remote) or on_received_from(paths, remote), and
on_upload_end(id, remote, ok, error). "ask" is the id the accepted request was granted under.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import logging
from pathlib import Path
import secrets
import shutil
import threading
import time
from typing import Callable, Optional, Sequence

from .archive import (DEFAULT_MAX_EXTRACT_BYTES, StreamingArchiveExtractor, ask_size_limit, ask_wrapper_dirs,
                      settle)

LOG = logging.getLogger(__name__)

# No byte of an upload for this long: the sender is gone. AWDL goes silent for many seconds at a
# time (18 s seen), and the sender's TCP backs off on top of that.
UPLOAD_IDLE_TIMEOUT = 120.0
# An upload is unpacked in a folder of its own with this name, inside the receive folder. What is in one
# when nothing is running is the first part of an upload that was cut off by a kill or a power cut.
PART_PREFIX = ".awdl-part-"


class UploadCancelled(Exception):
    """The user cancelled this upload."""

    def __str__(self) -> str:
        return "cancelled"


def peer_key(remote: str) -> str:
    """An address without its scope, as the key for "the same sender"."""
    return remote.split("%", 1)[0].strip().lower()


@dataclass
class UploadGrant:
    """One accepted /Ask, good for one upload."""

    until: float
    wrapper_dirs: frozenset[str] = field(default_factory=frozenset)
    max_bytes: int = DEFAULT_MAX_EXTRACT_BYTES
    id: str = ""  # the receiver's own name for the request


class UploadGrants:
    """Who may upload: an accepted /Ask opens the door for that sender's next /Upload.

    Without it anyone in radio range could POST /Upload straight away and put files into the user's
    Downloads with no prompt at all. The HTTPS and HTTP/3 servers share one instance, since a sender
    may ask on one and upload on the other.
    """

    # A phone may have to fetch the originals from its cloud first
    TTL = 900.0

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._grants: dict[str, list[UploadGrant]] = {}

    def grant(self, remote: str, files: Sequence[dict] = (), id: str = "") -> None:
        grant = UploadGrant(time.monotonic() + self.TTL, ask_wrapper_dirs(files), ask_size_limit(files), id)
        with self._lock:
            self._grants.setdefault(peer_key(remote), []).append(grant)

    def take(self, remote: str) -> Optional[UploadGrant]:
        """The sender's oldest grant that is still good, or None. It is used up by this."""
        now = time.monotonic()
        with self._lock:
            for key in list(self._grants):
                self._grants[key] = [g for g in self._grants[key] if g.until > now]
                if not self._grants[key]:
                    del self._grants[key]
            waiting = self._grants.get(peer_key(remote))
            return waiting.pop(0) if waiting else None

    def revoke(self, remote: str, id: str = "") -> None:
        """The user took this yes back before the sender made use of it."""
        with self._lock:
            waiting = self._grants.get(peer_key(remote), [])
            waiting[:] = [g for g in waiting if g.id != id]

    def put_back(self, remote: str, grant: UploadGrant) -> None:
        """The upload broke off: the same yes still covers another try, which has its time from now on
        (a big file may have taken longer than TTL already)."""
        grant.until = max(grant.until, time.monotonic() + self.TTL)
        with self._lock:
            self._grants.setdefault(peer_key(remote), []).insert(0, grant)

    def clear(self) -> None:
        with self._lock:
            self._grants.clear()


class IncomingUpload:
    """Feed it the body; then call deliver() or failed(). See the module docstring."""

    PROGRESS_INTERVAL = 0.2

    def __init__(self, ctx, remote: str, headers, cancel: Callable[[], None],
                 id_prefix: str = "", grant: Optional[UploadGrant] = None,
                 sample_bytes: int = 32) -> None:
        self.ctx = ctx
        self.remote = remote
        self.headers = headers
        self.grant = grant
        self.id = id_prefix + secrets.token_hex(6)
        self.started = time.monotonic()
        self.cancelled = False
        self.files: list[Path] = []
        self.sample = bytearray()  # the first bytes, for the log and for an upload we cannot read
        self._sample_bytes = 256 * 1024 if self._keep_dir() is not None else sample_bytes
        self._ended = False
        self._last_progress = 0.0
        self._cancel_transport = cancel
        try:
            self.total = max(0, int(headers.get("TotalBytes") or 0))
        except ValueError:
            self.total = 0
        self._part = Path(ctx.receive_dir) / f"{PART_PREFIX}{self.id}"
        self.extractor = StreamingArchiveExtractor(
            self._part,
            content_encoding=headers.get("Content-Encoding", "") or "",
            max_total_bytes=grant.max_bytes if grant is not None else DEFAULT_MAX_EXTRACT_BYTES,
            on_progress=self._progress,
            wrapper_dirs=grant.wrapper_dirs if grant is not None else (),
        )
        self._hook("on_upload_start", self.id, remote, self.total, self.cancel,
                   grant.id if grant is not None else "")

    def _keep_dir(self) -> Optional[Path]:
        return getattr(self.ctx, "keep_failed_dir", None)

    def _hook(self, name: str, *args) -> bool:
        """Call one of the receiver's hooks. An error in it is ours, never the upload's."""
        fn = getattr(self.ctx, name, None)
        if fn is None:
            return True
        try:
            fn(*args)
            return True
        except Exception:
            LOG.exception("%s failed for upload %s", name, self.id)
            return False

    def _progress(self, done: int, force: bool = False) -> None:
        now = time.monotonic()
        if force or now - self._last_progress >= self.PROGRESS_INTERVAL:
            self._last_progress = now
            self._hook("on_upload_progress", self.id, self.remote, done, self.total)

    def cancel(self) -> None:
        """From any thread: stop this upload."""
        self.cancelled = True
        self._cancel_transport()

    def feed(self, data: bytes) -> bool:
        """The next bytes of the body. True once the archive is whole (then call deliver())."""
        if self.cancelled:
            raise UploadCancelled()
        if len(self.sample) < self._sample_bytes:
            self.sample += data[:self._sample_bytes - len(self.sample)]
        if not self.extractor.feed(data):
            return False
        self._whole()
        return True

    def finish(self) -> None:
        """The body ended: raises unless the archive is whole."""
        if self.cancelled:
            raise UploadCancelled()
        self._whole()

    def _whole(self) -> None:
        self.files = settle(self._part, self.extractor.finish(), Path(self.ctx.receive_dir))

    @property
    def wire_bytes(self) -> int:
        return self.extractor.wire_bytes

    def deliver(self, how: str) -> None:
        """The files are the receiver's now. Runs even if our answer did not reach the sender."""
        if self._ended:
            return
        self._ended = True
        took = max(time.monotonic() - self.started, 1e-3)
        done = self.extractor.extracted_bytes
        LOG.info(
            "Upload: %d bytes (%d extracted) in %.1f s (%.1f MB/s), Content-Type %r, Content-Encoding %r, "
            "Transfer-Encoding %r, TotalBytes %r, body ended by %s, first bytes %s",
            self.wire_bytes, done, took, done / took / 1e6,
            self.headers.get("Content-Type", ""), self.headers.get("Content-Encoding", ""),
            self.headers.get("Transfer-Encoding", ""), self.headers.get("TotalBytes"), how,
            bytes(self.sample[:16]).hex(),
        )
        LOG.info("Received %d file(s) into %s", len(self.files), self.ctx.receive_dir)
        self.total = max(self.total, done)
        self._progress(self.total, force=True)
        ok = self._hook("on_received", self.files)
        if getattr(self.ctx, "on_received_upload", None) is not None:
            ok = self._hook("on_received_upload", self.id, self.files, self.remote) and ok
        else:
            ok = self._hook("on_received_from", self.files, self.remote) and ok
        self._hook("on_upload_end", self.id, self.remote, ok, "" if ok else "could not hand over the files")

    def failed(self, exc: BaseException) -> None:
        """The upload did not work out: remove what it wrote and say so."""
        if self._ended:
            return
        self._ended = True
        wire = self.wire_bytes
        self.extractor.abort()
        shutil.rmtree(self._part, ignore_errors=True)
        why = "cancelled" if self.cancelled else (str(exc) or type(exc).__name__)
        if self.cancelled:
            LOG.info("Upload from %s cancelled after %d bytes", self.remote, wire)
        else:
            LOG.warning("Upload from %s failed after %d bytes: %s", self.remote, wire, why)
            uploads = getattr(self.ctx, "uploads", None)
            if self.grant is not None and uploads is not None:
                uploads.put_back(self.remote, self.grant)
            if self._keep_dir() is not None and self.sample:
                keep_failed_upload(self._keep_dir(), self.headers, bytes(self.sample))
        self._hook("on_upload_end", self.id, self.remote, False, why)


_KEEP_MAX = 8  # uploads kept per directory; a refusing phone retries several times a minute


def keep_failed_upload(keep: Path, headers, body: bytes) -> None:
    """Keep the start of an upload we could not unpack (it is the sender's file: results only)."""
    try:
        keep.mkdir(parents=True, exist_ok=True)
        if len(list(keep.glob("upload-*.bin"))) >= _KEEP_MAX:
            LOG.info("Not keeping another upload: %d already in %s", _KEEP_MAX, keep)
            return
        stem = keep / f"upload-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"
        stem.with_suffix(".bin").write_bytes(body)
        stem.with_suffix(".headers.txt").write_text(str(headers))
        LOG.warning("Kept the upload for analysis: %s.bin", stem)
    except Exception as exc:
        LOG.debug("could not keep the upload: %s", exc)
