# SPDX-License-Identifier: GPL-2.0-only
"""What is copied on the user's Mac or iPhone, on the clipboard here, with nothing installed there.

Apple devices of one account offer their clipboard to each other. This is the asking side of that: it
finds the devices on the local network and over AWDL, keeps one connection to each, and puts what was
copied on the Wayland clipboard. The protocol is in the `companion` package.

It needs the identity of a device of that account, which the user brings from a Mac of theirs (see
import_identity()). Without it nothing here runs. Pictures, files and long texts come over a second
connection, which also needs that account's certificate.

The other direction is not possible this way: an Apple device asks only devices that its account knows.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import logging
import os
from pathlib import Path
import shutil
import threading
import time
from typing import Callable, Iterable, Optional

from .clipdata import Shelf, files_content, image_content
from .companion import bulk, credentials, discovery, identity, pasteboard, protocol
from .companion.backoff import delay as backoff_delay
from .companion.session import Session
from .wlclip import SECRET_MIME, ClipboardError, Content, Selection, text_content

LOG = logging.getLogger(__name__)

IDENTITY_FILES = ("rapport_identity.json", "rapport_ids.json")
KEY_FILES = ("certificate.pem", "key.pem")
OPTIONAL_FILES = ("validation_record.cms",)
MAX_CREDENTIAL = 1 << 20

# A copy is fetched as soon as it is made, so that pasting is at once. Not when it is this large.
MAX_FETCH = 200 * 1000 * 1000
MAX_ECHO_TEXT = 1 << 20

POLL_ACTIVE = 2.0  # seconds between questions while the device is in use ...
POLL_IDLE = 15.0
POLL_SILENT = 30.0  # an iPhone answers nothing while it is locked
ACTIVE_FOR = 600.0  # ... that is, this long after the last copy or Bluetooth hint
HINT_FOR = 60.0
SCAN_NONE, SCAN_SOME = 15.0, 90.0
# A device that is not of the user's account says no; ask it again after this long
REFUSED_FOR = 900.0
FETCH_RETRY, FETCH_TRIES = 30.0, 3
# Which of two copies is the newer one cannot be told if we did not hear from the device for this long
BLIND = 30.0

SECRET_UTIS = ("org.nspasteboard.ConcealedType", "org.nspasteboard.TransientType")
TEXT_UTIS = ("public.utf8-plain-text", "public.text", "public.utf16-plain-text",
             "public.utf16-external-plain-text")
IMAGE_UTIS = {"public.png": "image/png", "public.jpeg": "image/jpeg", "public.tiff": "image/tiff",
              "public.heic": "image/heic", "com.compuserve.gif": "image/gif"}


# --------------------------------------------------------------- identity


def import_identity(source: Path, folder: Path) -> str:
    """Take over the files a user brought from their Mac. Returns what works with them; raises ValueError
    if they are not what they should be, and then leaves what was there."""
    source = Path(source)
    found: dict[str, bytes] = {}
    for name in (*IDENTITY_FILES, *KEY_FILES, *OPTIONAL_FILES):
        path = next((p for p in (source / name, *sorted(source.glob(f"*/{name}"))) if p.is_file()), None)
        if path is not None:
            if path.stat().st_size > MAX_CREDENTIAL:
                raise ValueError(f"{name} is too large to be what it should be")
            found[name] = path.read_bytes()
    missing = [n for n in IDENTITY_FILES if n not in found]
    if missing:
        raise ValueError(f"{', '.join(missing)} not found in {source}")
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    trial = folder / ".new"
    shutil.rmtree(trial, ignore_errors=True)
    trial.mkdir(mode=0o700)
    try:
        for name, raw in found.items():
            fd = os.open(trial / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
        ident, _why = identity.load(str(trial))
        if ident is None:
            raise ValueError("the identity in these files cannot be read")
        for name in found:
            os.replace(trial / name, folder / name)
    finally:
        shutil.rmtree(trial, ignore_errors=True)
    if all((folder / n).is_file() for n in KEY_FILES):
        return "text, pictures and files"
    return "text"


def forget_identity(folder: Path) -> None:
    for name in (*IDENTITY_FILES, *KEY_FILES, *OPTIONAL_FILES):
        (folder / name).unlink(missing_ok=True)


@dataclass(frozen=True)
class Setup:
    """What there is to work with. `error` says why there is nothing."""

    identity: Optional[identity.Identity]
    files: bool
    error: str = ""
    warning: str = ""


def look_up_setup(folder: Path) -> Setup:
    if not (folder / IDENTITY_FILES[0]).is_file():
        return Setup(None, False, "not set up")
    ident, _why = identity.load(str(folder))
    if ident is None:
        return Setup(None, False, "the identity files cannot be read; import them again")
    if not all((folder / n).is_file() for n in KEY_FILES):
        return Setup(ident, False, warning="Only text: the certificate for pictures and files is missing")
    cert = credentials.check(str(folder), str(folder))[0]
    if cert.status == "expired":
        return Setup(ident, False, warning="Only text: the certificate for pictures and files has expired")
    return Setup(ident, True)


# -------------------------------------------------------- finding devices


@dataclass(frozen=True)
class Endpoint:
    address: str
    port: int
    iface: str  # "" on the local network
    name: str = ""
    host: str = ""

    @property
    def key(self) -> str:
        return self.host or self.name or self.address


class Finder:
    """Devices that could be the user's. Other people's are among them: only asking tells."""

    AVAHI_EVERY = 300.0

    def __init__(self, awdl: str = "awdl0") -> None:
        self.awdl = awdl
        self._avahi_at = float("-inf")

    def __call__(self) -> list[Endpoint]:
        out: list[Endpoint] = []
        lan = discovery.lan_interface()
        if lan and lan != self.awdl:
            found = discovery.resolve_companion_link(lan, timeout=2.0)
            if not found and time.monotonic() - self._avahi_at > self.AVAHI_EVERY:
                self._avahi_at = time.monotonic()
                found = discovery.avahi_browse()
            out += self._endpoints(found, "", lan)
        if discovery.awdl_up(self.awdl):
            near = discovery.awdl_neighbors(self.awdl)[-16:]
            for addr, found in discovery.resolve_companion_link_many(self.awdl, near).items():
                out += [Endpoint(addr, i.port, self.awdl, i.name, i.host) for i in found[:1] if i.port]
        return out

    @staticmethod
    def _endpoints(found: Iterable[discovery.Instance], iface: str, lan: str) -> list[Endpoint]:
        out = []
        for i in found:
            # A link-local address would need its interface; every device here has a better one
            addrs = [a for a in i.addresses if not a.lower().startswith("fe80:")]
            addr = next((a for a in addrs if ":" not in a), addrs[0] if addrs else "")
            if addr and i.port:
                out.append(Endpoint(addr, i.port, iface, i.name, i.host))
            elif i.port and i.addresses:
                out.append(Endpoint(i.addresses[0].split("%")[0], i.port, lan, i.name, i.host))
        return out


# ------------------------------------------------------------ one copy


@dataclass
class Copy:
    """One thing that was copied, in the types it can be pasted as."""

    content: dict[str, Content]
    what: str  # "text", "picture", "2 files"
    text: Optional[str] = None


def _inline(pb: dict, item: dict, uti: str) -> Optional[bytes]:
    return pasteboard.representation({**pb, "items": [item]}, uti)


def _decode_text(uti: str, raw: bytes) -> str:
    if "utf16" in uti:
        return raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-16-le", "replace")
    return raw.decode("utf-8", "replace")


def read_copy(pb: dict, files: Iterable[Path] = ()) -> Optional[Copy]:
    """A pasteboard as the Mac sends it, as something to paste here. None if there is nothing for us."""
    paths = [Path(f) for f in files]
    items = pb.get("items") or []
    secret = any(uti in SECRET_UTIS for item in items for uti in item.get("types") or {})
    if paths:
        out = Copy(files_content(paths), paths[0].name if len(paths) == 1 else f"{len(paths)} files")
    else:
        texts, html, rtf, image = [], b"", b"", None
        for item in items:
            text = next((_decode_text(u, raw) for u in TEXT_UTIS
                         if (raw := _inline(pb, item, u)) is not None), None)
            if text is not None:
                texts.append(text)
            html = html or _inline(pb, item, "public.html") or b""
            rtf = rtf or _inline(pb, item, "public.rtf") or b""
            image = image or next(((mime, raw) for uti, mime in IMAGE_UTIS.items()
                                   if (raw := _inline(pb, item, uti))), None)
        content: dict[str, Content] = {}
        if image is not None:
            content.update(image_content(*image))
        text = "\n".join(texts) if texts else None
        if text:
            content.update(text_content(text))
        # Several items: the parts belong together only as text
        if html and len(items) == 1:
            content["text/html"] = html
        if rtf and len(items) == 1:
            content["text/rtf"] = content["application/rtf"] = rtf
        if not content:
            return None
        out = Copy(content, "picture" if image is not None and not text else "text", text)
    if secret:
        out.content[SECRET_MIME] = b"secret"
    return out


def generation(pb: Optional[dict]) -> str:
    """The same for as long as the device holds the same copy; "" if it has nothing to paste."""
    if pb is None or not pb.get("items"):
        return ""
    if pb.get("bulk"):
        return "bulk:" + bulk.generation_key(pb)
    h = hashlib.sha256()
    for item in pb["items"]:
        for uti in sorted(item.get("types") or {}):
            raw = _inline(pb, item, uti)
            h.update(uti.encode() + b"\0" + (b"-" if raw is None else hashlib.sha256(raw).digest()))
    return h.hexdigest()


# --------------------------------------------------------------- the rest


class _Device:
    """One of the user's devices, asked on a thread of its own."""

    def __init__(self, hub: "AppleClipboard", endpoints: list[Endpoint]) -> None:
        self.hub = hub
        self.endpoints = endpoints
        self.name = endpoints[0].name
        self.session: Optional[Session] = None
        self.proven = False  # it has answered: it is one of the user's
        self.state = "connecting"
        self.last_ok = 0.0
        self.last_used = 0.0  # the last copy or hint
        self.holding: Optional[str] = None  # the copy it had when we last asked
        self.fetch_key, self.fetch_tries, self.fetch_at = "", 0, 0.0
        self.wake = threading.Event()
        self.over = threading.Event()
        self.thread = threading.Thread(target=self._run, name="clip-apple", daemon=True)

    def interval(self, now: float) -> float:
        return POLL_ACTIVE if now - self.last_used < ACTIVE_FOR else POLL_IDLE

    def _run(self) -> None:
        fails = 0
        try:
            while not self._stopped():
                try:
                    self._ask()
                except protocol.StopRequested:
                    return
                except (protocol.PeerError, OSError, ValueError) as exc:
                    self._close()
                    if not self.proven and isinstance(exc, protocol.AuthFailed):
                        self.hub._refused(self, str(exc))
                        return
                    fails += 1
                    LOG.debug("%s: %s", self.name, exc)
                    if fails >= (4 if self.proven else 2):
                        if not self.proven:
                            self.hub._refused(self, str(exc))
                        return
                    self.endpoints = self.endpoints[1:] + self.endpoints[:1]
                    self._set("silent" if self.proven else "connecting")
                    wait = backoff_delay(fails - 1)
                else:
                    fails, wait = 0, self.interval(time.monotonic())
                self.wake.wait(wait)
                self.wake.clear()
        except Exception:
            LOG.exception("%s: asking for its clipboard failed", self.name)
        finally:
            self._close()
            self.hub._left(self)

    def _stopped(self) -> bool:
        return self.over.is_set() or self.hub._stop.is_set()

    def _close(self) -> None:
        session, self.session = self.session, None
        if session is not None:
            session.close()

    def _set(self, state: str) -> None:
        if state != self.state:
            self.state = state
            self.hub._tell()

    def _ask(self) -> None:
        # A device closes the older of two connections, and one that is quiet for long may be dead
        if self.session is not None and self.session.recycle_needed():
            self._close()
        fresh = self.session is None
        if self.session is None:
            self.session = self.hub._connect(self.endpoints[0])
        _resp, pb = self.session.payload_request(should_stop=self._stopped)
        if fresh and not self.proven:
            self.name = self.session.peer_name or self.name
            if not self.hub._welcome(self):
                self.over.set()
                raise protocol.StopRequested()
        self.proven = True
        self._set("connected")
        blind = not self.last_ok or time.monotonic() - self.last_ok > BLIND
        self.hub._take(self, pb, blind)
        self.last_ok = time.monotonic()


class AppleClipboard:
    """on_copy(device name, what) after something was put on the clipboard; on_notice(text) for the user;
    on_state() when devices() or status() changed. All from other threads."""

    def __init__(self, folder: Path, clip, shelf: Path,
                 on_copy: Optional[Callable[[str, str], None]] = None,
                 on_notice: Optional[Callable[[str], None]] = None,
                 on_state: Optional[Callable[[], None]] = None,
                 finder: Optional[Callable[[], list[Endpoint]]] = None,
                 connect: Optional[Callable[[Endpoint, identity.Identity], Session]] = None,
                 fetch: Callable[..., bulk.Payload] = bulk.fetch) -> None:
        self.folder = Path(folder)
        self.clip = clip
        self.shelf = Shelf(shelf)
        self.on_copy, self.on_notice, self.on_state = on_copy, on_notice, on_state
        self._finder = finder or Finder()
        self._open = connect or _open_session
        self._fetch = fetch
        self.setup = Setup(None, False, "off")
        self._lock = threading.RLock()
        self._apply = threading.Lock()  # one copy at a time reaches the clipboard
        self._devices: list[_Device] = []
        self._no: dict[str, float] = {}  # not the user's: endpoint key -> until when
        # Device name -> what it had and when we last heard it. An iPhone goes away each time it locks.
        self._memory: dict[str, tuple[Optional[str], float]] = {}
        self._stop = threading.Event()
        self._scan = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._local_at = 0.0  # when something was last copied here
        self._hint_at = float("-inf")
        self._paused = False

    # ------------------------------------------------------------- control

    def start(self) -> bool:
        """False if it is not set up; setup.error says why."""
        self.stop()
        self.setup = look_up_setup(self.folder)
        if self.setup.identity is None:
            self._tell()
            return False
        self._stop = threading.Event()
        self._scan.set()
        self.shelf.clear()
        self._thread = threading.Thread(target=self._scan_loop, args=(self._stop,), name="clip-scan", daemon=True)
        self._thread.start()
        self._tell()
        return True

    def stop(self) -> None:
        self._stop.set()
        self._scan.set()
        with self._lock:
            devices, self._devices = self._devices, []
            self._no.clear()
        for d in devices:
            d.over.set()
            d.wake.set()
        thread, self._thread = self._thread, None
        if thread is not None and thread is not threading.current_thread():
            thread.join(3)
        for d in devices:
            if d.thread is not threading.current_thread():
                d.thread.join(3)

    @property
    def running(self) -> bool:
        return self._thread is not None

    def pause(self, paused: bool) -> None:
        """While the screen is locked there is nobody to paste."""
        self._paused = paused
        if not paused:
            self._scan.set()
            with self._lock:
                for d in self._devices:
                    d.wake.set()

    def hint(self) -> None:
        """Bluetooth heard that something was copied nearby: ask now instead of at the next turn."""
        if not self.running:
            return
        self._hint_at = time.monotonic()
        with self._lock:
            devices = list(self._devices)
        for d in devices:
            d.last_used = self._hint_at
            d.wake.set()
        if not devices:
            self._scan.set()

    def local_change(self, sel: Selection) -> None:
        """The clipboard here changed (every change, ours too)."""
        if sel.mimes and not sel.token:
            self.note_local()

    def note_local(self) -> None:
        """What is on the clipboard now is newer than anything we know of the devices."""
        self._local_at = time.monotonic()

    def devices(self) -> list[dict]:
        with self._lock:
            return [{"name": d.name, "state": d.state, "over": d.endpoints[0].iface or "network"}
                    for d in self._devices if d.proven]

    def status(self) -> str:
        """One line for the user."""
        if not self.running:
            return "Off" if self.setup.error in ("", "off") else self.setup.error.capitalize()
        names = [d["name"] or "a device" for d in self.devices()]
        if not names:
            return self.setup.warning or "Looking for your devices"
        line = "From " + ", ".join(names)
        return f"{line}. {self.setup.warning}" if self.setup.warning else line

    # ------------------------------------------------------------- devices

    def _connect(self, ep: Endpoint) -> Session:
        assert self.setup.identity is not None
        return self._open(ep, self.setup.identity)

    def _scan_loop(self, stop: threading.Event) -> None:
        while not stop.is_set():
            self._scan.clear()
            if not self._paused:
                try:
                    self._look_around(stop)
                except Exception:
                    LOG.exception("looking for Apple devices failed")
            with self._lock:
                some = any(d.proven for d in self._devices)
            self._scan.wait(SCAN_SOME if some else SCAN_NONE)

    def _look_around(self, stop: threading.Event) -> None:
        found: dict[str, list[Endpoint]] = {}
        for ep in self._finder():
            found.setdefault(ep.key, []).append(ep)
        now = time.monotonic()
        with self._lock:
            if stop.is_set():
                return
            self._no = {k: t for k, t in self._no.items() if t > now}
            for key, eps in found.items():
                old = next((d for d in self._devices if any(e.key == key for e in d.endpoints)), None)
                if old is not None:
                    # The port of an iPhone changes, and a device may now also be here the other way
                    old.endpoints = [e for e in old.endpoints if e in eps] + \
                                    [e for e in eps if e not in old.endpoints]
                elif key not in self._no:
                    dev = _Device(self, eps)
                    self._devices.append(dev)
                    dev.thread.start()

    def _welcome(self, dev: _Device) -> bool:
        """A device answered for the first time. False if we already talk to it: a Mac is found on the
        local network and over AWDL, under two names. The local network is the faster way."""
        with self._lock:
            twin = next((d for d in self._devices if d is not dev and d.proven and d.name
                         and d.name == dev.name), None)
            if twin is None:
                dev.holding, dev.last_ok = self._memory.get(dev.name, (None, 0.0))
                return True
            if not twin.endpoints[0].iface or dev.endpoints[0].iface:
                twin.endpoints += [e for e in dev.endpoints if e not in twin.endpoints]
                return False
            # This one is better. It goes on where the other one was.
            dev.endpoints += [e for e in twin.endpoints if e not in dev.endpoints]
            dev.holding, dev.last_ok, dev.last_used = twin.holding, twin.last_ok, twin.last_used
            self._devices.remove(twin)
        twin.over.set()
        twin.wake.set()
        return True

    def _refused(self, dev: _Device, why: str) -> None:
        LOG.debug("%s is not one of the user's devices: %s", dev.name, why)
        with self._lock:
            for ep in dev.endpoints:
                self._no[ep.key] = time.monotonic() + REFUSED_FOR

    def _left(self, dev: _Device) -> None:
        with self._lock:
            if dev in self._devices:
                self._devices.remove(dev)
                if dev.proven and dev.name:
                    self._memory[dev.name] = (dev.holding, dev.last_ok)
        self._tell()

    def _tell(self) -> None:
        if self.on_state is not None:
            self.on_state()

    # -------------------------------------------------------------- copies

    def _take(self, dev: _Device, pb: Optional[dict], blind: bool) -> None:
        """What a device answered."""
        key = generation(pb)
        if key == dev.holding:
            return
        first, now = dev.holding is None, time.monotonic()
        if not key:
            dev.holding = key
            return
        assert pb is not None
        hinted = now - self._hint_at < HINT_FOR
        if blind and not hinted:
            # Copied while we could not hear it. Leave what the user copied here, if anything.
            newer_here = self._local_at > dev.last_ok if not first else True
            if newer_here and self.clip.selection().mimes:
                dev.holding = key
                return
        if pb.get("bulk"):
            copy = self._get(dev, pb, key)
            if copy is None:
                return
        else:
            copy = read_copy(pb)
        dev.last_used = now
        if copy is None:
            dev.holding = key
            return
        with self._apply:
            if self._stop.is_set():
                return
            if self._is_here(copy):
                dev.holding = key
                return
            try:
                self.clip.offer(copy.content)
            except ClipboardError as exc:  # it will be tried again: the copy is not marked as had
                LOG.warning("Cannot set the clipboard: %s", exc)
                return
            dev.holding = key
            self.shelf.prune()
        LOG.info("The clipboard of %s: %s", dev.name or "a device", "text" if copy.text else "picture or files")
        if self.on_copy is not None:
            self.on_copy(dev.name, copy.what)

    def _is_here(self, copy: Copy) -> bool:
        """The same text is on the clipboard already: it went from here to there."""
        if copy.text is None or len(copy.text) > MAX_ECHO_TEXT:
            return False
        sel = self.clip.selection()
        return bool(sel.mimes) and self.clip.read_text(sel, MAX_ECHO_TEXT * 4) == copy.text

    def _get(self, dev: _Device, pb: dict, key: str) -> Optional[Copy]:
        """Fetch what is too large to come with the answer. None if it did not work (this time)."""
        now = time.monotonic()
        if dev.fetch_key != key:
            dev.fetch_key, dev.fetch_tries = key, 0
        elif now - dev.fetch_at < FETCH_RETRY:
            return None
        size = pb.get("data_size") or 0
        who = dev.name or "Your device"
        if not self.setup.files:
            return self._give_up(dev, key, f"{who} has something to paste that needs the certificate for "
                                           "pictures and files")
        if size > MAX_FETCH:
            return self._give_up(dev, key, f"What was copied on {who} is too large ({size / 1e6:.0f} MB). "
                                           "Send it with AirDrop instead.")
        if not self.shelf.room(size):
            return self._give_up(dev, key, f"There is no room on the disk for what was copied on {who}")
        dev.fetch_tries += 1
        dev.fetch_at = now
        ep, box = dev.endpoints[0], self.shelf.new()
        try:
            got = self._fetch(pb, keys_dir=str(self.folder), max_bytes=MAX_FETCH, download_dir=str(box),
                              address=ep.address if ep.iface else None, iface=ep.iface or None, resolver=_find_stream,
                              log=lambda text: LOG.debug("%s: %s", dev.name, text))
        except bulk.Refused as exc:
            LOG.info("%s: %s", dev.name, exc)
            return self._give_up(dev, key, f"What was copied on {who} cannot be pasted here")
        except (bulk.BulkError, OSError, ValueError) as exc:
            LOG.info("Fetching what was copied on %s failed: %s", dev.name, exc)
            if dev.fetch_tries >= FETCH_TRIES:
                return self._give_up(dev, key, f"What was copied on {who} could not be fetched")
            return None
        copy = read_copy(got.as_inline(), [Path(f.path) for f in got.files])
        if got.refused:
            LOG.info("%s: %d file(s) did not come", dev.name, len(got.refused))
            self._notice(f"Not all of what was copied on {who} could be fetched")
        if copy is None:
            return self._give_up(dev, key, "")
        return copy

    def _give_up(self, dev: _Device, key: str, why: str) -> None:
        dev.holding = key
        if why:
            self._notice(why)

    def _notice(self, text: str) -> None:
        if self.on_notice is not None:
            self.on_notice(text)


def _find_stream(descriptor: dict, address: Optional[str] = None, iface: Optional[str] = None) -> tuple[str, int]:
    """Where to fetch a large copy. The protocol package asks avahi on the local network, which many
    systems do not run; the question is simple enough to ask it ourselves first."""
    name = str(descriptor.get("bonjour_name") or "").lower()
    lan = None if iface else discovery.lan_interface()
    if name and lan:
        records = discovery.query_v4(lan, (bulk.CONTINUITY_MDNS,), timeout=1.5)
        for i in discovery.instances_from_records(records, (bulk.CONTINUITY_MDNS,)):
            addr = next((a for a in i.addresses if ":" not in a), "")
            if i.name.lower() == name and i.port and addr:
                return addr, i.port
    return bulk.resolve(descriptor, address=address, iface=iface)


def _open_session(ep: Endpoint, ident: identity.Identity) -> Session:
    return Session(ep.address, ep.port, ident.ed_sk, ident.ed_pk_hex, ident.ids_id,
                   iface=ep.iface or None).open()
