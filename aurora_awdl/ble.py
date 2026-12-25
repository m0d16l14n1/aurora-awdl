# SPDX-License-Identifier: GPL-2.0-only
"""BLE proximity wake advertisement encoding, decoding, and BlueZ integration.

Broadcasts and detects short proximity trigger frames over Bluetooth Low Energy
so nearby peers bring up their peer-to-peer Wi-Fi interface and publish the
file-transfer service.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import logging
import re
import shutil
import struct
import subprocess
import threading
import time
from typing import Callable, Optional, Sequence

LOG = logging.getLogger(__name__)

# Manufacturer ID (little-endian on air: 0x4c, 0x00) and Continuity TLV types.
MANUFACTURER_ID = 0x004C
WAKE_TLV_TYPE = 0x05
WAKE_TLV_LEN = 0x12
WAKE_VERSION = 0x01
WAKE_HEADER_PAD = 8
WAKE_HASH_SLOTS = 4

AIRPLAY_TARGET_TLV_TYPE = 0x09
AIRPLAY_SOURCE_TLV_TYPE = 0x0A
HANDOFF_TLV_TYPE = 0x0C
NEARBY_INFO_TLV_TYPE = 0x10

CONTINUITY_TYPE_NAMES: dict[int, str] = {
    WAKE_TLV_TYPE: "awdl-wake",
    AIRPLAY_TARGET_TLV_TYPE: "airplay-target",
    AIRPLAY_SOURCE_TLV_TYPE: "airplay-source",
    HANDOFF_TLV_TYPE: "handoff",
    NEARBY_INFO_TLV_TYPE: "nearby-info",
}


@dataclass(frozen=True)
class ContinuityFrame:
    """One decoded TLV inside manufacturer-specific BLE data (company ID 0x004c)."""

    tlv_type: int
    payload: bytes

    @property
    def kind(self) -> str:
        return CONTINUITY_TYPE_NAMES.get(self.tlv_type, f"type-0x{self.tlv_type:02x}")


@dataclass(frozen=True)
class AirPlayTargetBeacon:
    """BLE AirPlay receiver proximity beacon (TLV type 0x09, 6-byte body)."""

    flags: int = 0x00
    config_seed: int = 0x00
    ipv4: str = "0.0.0.0"

    def to_tlv_bytes(self) -> bytes:
        import socket
        ip_bytes = socket.inet_aton(self.ipv4)
        body = bytes([self.flags & 0xFF, self.config_seed & 0xFF]) + ip_bytes
        return bytes([AIRPLAY_TARGET_TLV_TYPE, len(body)]) + body

    def to_ad_bytes(self) -> bytes:
        tlv = self.to_tlv_bytes()
        mfg = struct.pack("<H", MANUFACTURER_ID) + tlv
        return bytes([len(mfg) + 1, 0xFF]) + mfg


@dataclass(frozen=True)
class HandoffFrame:
    """Decoded BLE Handoff frame header (TLV type 0x0C, 14-byte body)."""

    clipboard_ready: bool
    sequence: int
    auth_tag: int
    encrypted_payload: bytes


@dataclass(frozen=True)
class NearbyInfoFrame:
    """Decoded BLE Nearby status frame (TLV type 0x10)."""

    activity_level: int
    status_flags: int
    data_flags: int
    auth_tag: bytes = b""


@dataclass(frozen=True)
class WakePayload:
    """Decoded 18-byte proximity wake payload."""

    version: int = WAKE_VERSION
    hashes: tuple[bytes, bytes, bytes, bytes] = (
        b"\x00\x00",
        b"\x00\x00",
        b"\x00\x00",
        b"\x00\x00",
    )
    trailer: int = 0

    def to_tlv_bytes(self) -> bytes:
        """Encode as manufacturer-data payload (type + length + 18-byte body)."""
        if len(self.hashes) != WAKE_HASH_SLOTS:
            raise ValueError(f"expected {WAKE_HASH_SLOTS} hash slots")
        body = bytearray(WAKE_TLV_LEN)
        body[WAKE_HEADER_PAD] = self.version & 0xFF
        off = WAKE_HEADER_PAD + 1
        for h in self.hashes:
            if len(h) != 2:
                raise ValueError("each contact hash slot must be 2 bytes")
            body[off : off + 2] = h
            off += 2
        body[WAKE_TLV_LEN - 1] = self.trailer & 0xFF
        return bytes([WAKE_TLV_TYPE, WAKE_TLV_LEN]) + bytes(body)

    def to_ad_bytes(self) -> bytes:
        """Encode full Manufacturer Specific Data AD structure (including length/type)."""
        tlv = self.to_tlv_bytes()
        mfg = struct.pack("<H", MANUFACTURER_ID) + tlv
        return bytes([len(mfg) + 1, 0xFF]) + mfg


def short_contact_hash(identifier: str) -> bytes:
    """Compute the 2-byte truncated SHA-256 hash used in proximity wake frames."""
    normalized = identifier.strip().lower().encode("utf-8")
    return hashlib.sha256(normalized).digest()[:2]


def build_wake_payload(identifiers: Sequence[str] = ()) -> WakePayload:
    """Build a proximity wake payload for up to 4 contact identifiers."""
    slots: list[bytes] = []
    for ident in identifiers[:WAKE_HASH_SLOTS]:
        slots.append(short_contact_hash(ident))
    while len(slots) < WAKE_HASH_SLOTS:
        slots.append(b"\x00\x00")
    return WakePayload(
        version=WAKE_VERSION,
        hashes=(slots[0], slots[1], slots[2], slots[3]),
        trailer=0,
    )


def parse_continuity_frames(data: bytes) -> list[ContinuityFrame]:
    """Extract all Continuity TLVs from manufacturer-specific payload bytes (after 0x004c)."""
    frames: list[ContinuityFrame] = []
    pos = 0
    while pos + 2 <= len(data):
        tlv_type = data[pos]
        tlv_len = data[pos + 1]
        pos += 2
        if pos + tlv_len > len(data):
            break
        frames.append(ContinuityFrame(tlv_type=tlv_type, payload=bytes(data[pos : pos + tlv_len])))
        pos += tlv_len
    return frames


def parse_ad_continuity_frames(ad_data: bytes) -> list[ContinuityFrame]:
    """Parse raw BLE advertising AD structures for all Continuity TLVs."""
    out: list[ContinuityFrame] = []
    pos = 0
    while pos < len(ad_data):
        length = ad_data[pos]
        if length == 0 or pos + 1 + length > len(ad_data):
            break
        ad_type = ad_data[pos + 1]
        payload = ad_data[pos + 2 : pos + 1 + length]
        if ad_type == 0xFF and len(payload) >= 2:
            mfg_id = struct.unpack_from("<H", payload, 0)[0]
            if mfg_id == MANUFACTURER_ID:
                out.extend(parse_continuity_frames(payload[2:]))
        pos += 1 + length
    return out


def decode_continuity_frame(frame: ContinuityFrame):
    """Decode a ContinuityFrame into a typed dataclass when recognized, else None."""
    body = frame.payload
    if frame.tlv_type == WAKE_TLV_TYPE and len(body) == WAKE_TLV_LEN:
        version = body[WAKE_HEADER_PAD]
        h_off = WAKE_HEADER_PAD + 1
        hashes = (
            bytes(body[h_off : h_off + 2]),
            bytes(body[h_off + 2 : h_off + 4]),
            bytes(body[h_off + 4 : h_off + 6]),
            bytes(body[h_off + 6 : h_off + 8]),
        )
        return WakePayload(version=version, hashes=hashes, trailer=body[WAKE_TLV_LEN - 1])
    if frame.tlv_type == AIRPLAY_TARGET_TLV_TYPE and len(body) >= 6:
        import socket
        return AirPlayTargetBeacon(
            flags=body[0],
            config_seed=body[1],
            ipv4=socket.inet_ntoa(body[2:6]),
        )
    if frame.tlv_type == HANDOFF_TLV_TYPE and len(body) >= 4:
        clipboard_ready = bool(body[0] & 0x08)
        seq = struct.unpack_from("<H", body, 1)[0]
        auth_tag = body[3]
        return HandoffFrame(
            clipboard_ready=clipboard_ready,
            sequence=seq,
            auth_tag=auth_tag,
            encrypted_payload=bytes(body[4:]),
        )
    if frame.tlv_type == NEARBY_INFO_TLV_TYPE and len(body) >= 2:
        return NearbyInfoFrame(
            activity_level=body[0] & 0x0F,
            status_flags=(body[0] >> 4) & 0x0F,
            data_flags=body[1],
            auth_tag=bytes(body[2:]),
        )
    return None


def parse_manufacturer_data(data: bytes) -> Optional[WakePayload]:
    """Extract a WakePayload from manufacturer-specific payload bytes (after 0x004c)."""
    for frame in parse_continuity_frames(data):
        if frame.tlv_type == WAKE_TLV_TYPE and len(frame.payload) == WAKE_TLV_LEN:
            decoded = decode_continuity_frame(frame)
            if isinstance(decoded, WakePayload):
                return decoded
    return None


def parse_ad_structures(ad_data: bytes) -> Optional[WakePayload]:
    """Parse raw BLE advertising AD structures for a proximity wake frame."""
    pos = 0
    while pos < len(ad_data):
        length = ad_data[pos]
        if length == 0:
            break
        if pos + 1 + length > len(ad_data):
            return None
        ad_type = ad_data[pos + 1]
        payload = ad_data[pos + 2 : pos + 1 + length]
        if ad_type == 0xFF and len(payload) >= 2:
            mfg_id = struct.unpack_from("<H", payload, 0)[0]
            if mfg_id == MANUFACTURER_ID:
                parsed = parse_manufacturer_data(payload[2:])
                if parsed is not None:
                    return parsed
        pos += 1 + length
    return None


class BlueZAdvertiser:
    """Best-effort BLE advertiser using BlueZ's btmgmt utility."""

    def __init__(self, adapter_index: int = 0, instance_id: int = 1) -> None:
        self.adapter_index = adapter_index
        self._active = False
        self._instance_id = instance_id

    def start(self, payload: WakePayload) -> bool:
        """Broadcast a non-connectable BLE wake frame if btmgmt is available."""
        return self.start_ad_bytes(payload.to_ad_bytes())

    def start_ad_bytes(self, ad_bytes: bytes) -> bool:
        """Broadcast raw BLE advertising AD bytes on this advertiser's instance slot."""
        btmgmt = shutil.which("btmgmt")
        if not btmgmt:
            LOG.debug("btmgmt not found; skipping BLE advertisement")
            return False
        ad_hex = ad_bytes.hex()
        # Clear any stale instance left behind by a previous run before re-adding.
        try:
            subprocess.run(
                [
                    btmgmt,
                    "--index",
                    str(self.adapter_index),
                    "rm-adv",
                    str(self._instance_id),
                ],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        cmd = [
            btmgmt,
            "--index",
            str(self.adapter_index),
            "add-adv",
            "-d",
            ad_hex,
            "-g",
            str(self._instance_id),
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                self._active = True
                LOG.info("BLE wake advertisement active on hci%d", self.adapter_index)
                return True
            LOG.debug("btmgmt add-adv failed (%d): %s", proc.returncode, proc.stderr.strip())
        except (OSError, subprocess.SubprocessError) as exc:
            LOG.debug("BLE wake advertisement unavailable: %s", exc)
        return False

    def stop(self) -> None:
        """Remove the active BLE wake advertisement."""
        if not self._active:
            return
        self._active = False
        btmgmt = shutil.which("btmgmt")
        if btmgmt:
            try:
                subprocess.run(
                    [btmgmt, "--index", str(self.adapter_index), "rm-adv", str(self._instance_id)],
                    capture_output=True, text=True, errors="replace", timeout=5, check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                LOG.debug("BLE wake advertisement not removed: %s", exc)


_HEX_DATA_RE = re.compile(r"Data(?:\[\d+\])?:\s*([0-9a-fA-F ]+)")
_APPLE_CO_RE = re.compile(r"Company:\s*Apple,\s*Inc\.\s*\(76\)")
_APPLE_TYPE_RE = re.compile(r"Type:.*\((\d+)\)")
_DATA_HDR_RE = re.compile(r"Data\[(\d+)\]:\s*$")
_HEX_DUMP_RE = re.compile(r"^\s+((?:[0-9a-fA-F]{2}\s+){1,16})")


def _parse_btmon_line(line: str) -> Optional[WakePayload]:
    """Extract a WakePayload from a single btmon(1) output line, if present."""
    m = _HEX_DATA_RE.search(line)
    if not m:
        return None
    hex_str = "".join(m.group(1).split())
    if len(hex_str) < 40 or (len(hex_str) % 2):
        return None
    try:
        raw = bytes.fromhex(hex_str)
    except ValueError:
        return None
    return parse_ad_structures(raw) or parse_manufacturer_data(raw)


def _parse_apple_body(tlv_type: int, body: bytes) -> Optional[WakePayload]:
    """Decode an Apple Continuity TLV parsed into type + body by btmon(1)."""
    if tlv_type == WAKE_TLV_TYPE and len(body) == WAKE_TLV_LEN:
        return parse_manufacturer_data(bytes([tlv_type, len(body)]) + body)
    return parse_ad_structures(body) or parse_manufacturer_data(body)


class BlueZWakeListener:
    """Best-effort passive BLE wake frame listener using btmon(1) + btmgmt(1)."""

    def __init__(
        self,
        adapter_index: int = 0,
        on_wake: Optional[Callable[[WakePayload], None]] = None,
        on_continuity: Optional[Callable[[ContinuityFrame], None]] = None,
        debounce_sec: float = 2.0,
        scan_interval_sec: float = 2.0,
        enable_scan: bool = True,
    ) -> None:
        self.adapter_index = adapter_index
        self.on_wake = on_wake
        self.on_continuity = on_continuity
        self.debounce_sec = debounce_sec
        self.scan_interval_sec = scan_interval_sec
        self.enable_scan = enable_scan
        self._proc: Optional[subprocess.Popen[str]] = None
        self._scan_proc: Optional[subprocess.Popen[str]] = None
        self._scan_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._scan_thread: Optional[threading.Thread] = None
        self._last_wake = 0.0

    def start(self) -> bool:
        """Start monitoring BLE advertisements for proximity wake frames."""
        btmon = shutil.which("btmon")
        if not btmon:
            LOG.debug("btmon not found; skipping BLE wake listener")
            return False
        self._stop.clear()
        if not self._spawn(btmon):
            return False
        self._thread = threading.Thread(
            target=self._watch,
            args=(btmon,),
            name=f"ble-wake-hci{self.adapter_index}",
            daemon=True,
        )
        self._thread.start()
        if self.enable_scan and shutil.which("btmgmt"):
            self._scan_thread = threading.Thread(
                target=self._scan_loop,
                name=f"ble-scan-hci{self.adapter_index}",
                daemon=True,
            )
            self._scan_thread.start()
        return True

    def _spawn(self, btmon: str) -> bool:
        try:
            proc = subprocess.Popen(
                [btmon, "-i", str(self.adapter_index)],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                errors="replace",  # device names come straight off the air
                bufsize=1,
            )
        except OSError as exc:
            LOG.debug("BLE wake listener unavailable: %s", exc)
            return False
        with self._scan_lock:
            if self._stop.is_set():
                proc.kill()
                proc.wait()
                return False
            self._proc = proc
        return True

    def _watch(self, btmon: str) -> None:
        """Read btmon for as long as we listen; when it ends (the adapter restarted), start it again."""
        while True:
            try:
                self._loop()
            except Exception as exc:
                LOG.warning("BLE wake listener: %s", exc)
            proc = self._proc
            if proc is not None:
                proc.kill()
                proc.wait()
            if self._stop.wait(3.0) or not self._spawn(btmon):
                return
            LOG.debug("btmon restarted")

    def _scan_loop(self) -> None:
        btmgmt = shutil.which("btmgmt")
        if not btmgmt:
            return
        cmd = [btmgmt, "--index", str(self.adapter_index), "find", "-l"]
        LOG.info("BLE passive LE discovery active on hci%d", self.adapter_index)
        while not self._stop.is_set():
            proc: Optional[subprocess.Popen[str]] = None
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    text=True,
                )
                with self._scan_lock:
                    if self._stop.is_set():
                        proc.terminate()
                        break
                    self._scan_proc = proc
                proc.wait()
            except OSError as exc:
                LOG.debug("BLE LE scan unavailable on hci%d: %s", self.adapter_index, exc)
                break
            finally:
                with self._scan_lock:
                    if self._scan_proc is proc:
                        self._scan_proc = None
            if self._stop.wait(self.scan_interval_sec):
                break

    def _emit_wake(self, payload: WakePayload) -> None:
        now = time.monotonic()
        if now - self._last_wake < self.debounce_sec:
            return
        self._last_wake = now
        # the hash slots tell one sender's frames from another's (each sender hashes its own contacts)
        LOG.info("Detected BLE proximity wake frame on hci%d (v%d, hashes %s)", self.adapter_index,
                 payload.version, ",".join(h.hex() for h in payload.hashes))
        if self.on_wake:
            try:
                self.on_wake(payload)
            except Exception as exc:
                LOG.debug("BLE wake callback error: %s", exc)

    def _emit_continuity(self, frame: ContinuityFrame) -> None:
        if self.on_continuity is not None:
            try:
                self.on_continuity(frame)
            except Exception as exc:
                LOG.debug("BLE continuity callback error: %s", exc)

    def _loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        in_apple = False
        apple_type = -1
        expect_bytes = 0
        buf = bytearray()

        def _flush() -> None:
            nonlocal expect_bytes, buf
            if expect_bytes and buf:
                raw_body = bytes(buf[:expect_bytes])
                if apple_type >= 0:
                    self._emit_continuity(ContinuityFrame(tlv_type=apple_type, payload=raw_body))
                parsed = _parse_apple_body(apple_type, raw_body)
                if parsed is not None:
                    self._emit_wake(parsed)
            expect_bytes = 0
            buf = bytearray()

        for line in proc.stdout:
            if self._stop.is_set():
                break
            if expect_bytes:
                hm = _HEX_DUMP_RE.match(line)
                if hm:
                    buf.extend(bytes.fromhex(hm.group(1)))
                    if len(buf) >= expect_bytes:
                        _flush()
                    continue
                _flush()
            if line.startswith((">", "<", "=")):
                in_apple = False
                apple_type = -1
                continue
            if _APPLE_CO_RE.search(line):
                in_apple = True
                apple_type = -1
                continue
            if in_apple:
                tm = _APPLE_TYPE_RE.search(line)
                if tm:
                    apple_type = int(tm.group(1))
                    continue
                dm = _DATA_HDR_RE.search(line)
                if dm:
                    expect_bytes = int(dm.group(1))
                    buf = bytearray()
                    continue
            m = _HEX_DATA_RE.search(line)
            if m:
                hex_str = "".join(m.group(1).split())
                if len(hex_str) >= 8 and not (len(hex_str) % 2):
                    try:
                        raw = bytes.fromhex(hex_str)
                    except ValueError:
                        raw = b""
                    if raw:
                        for cf in (parse_ad_continuity_frames(raw) or parse_continuity_frames(raw)):
                            self._emit_continuity(cf)
            payload = _parse_btmon_line(line)
            if payload is not None:
                self._emit_wake(payload)

    def stop(self) -> None:
        """Stop the background btmon listener and LE scanner."""
        self._stop.set()
        with self._scan_lock:
            scan_proc = self._scan_proc
            self._scan_proc = None
        if scan_proc is not None:
            try:
                scan_proc.terminate()
                scan_proc.wait(timeout=2.0)
            except (OSError, subprocess.SubprocessError):
                try:
                    scan_proc.kill()
                except OSError:
                    pass
        with self._scan_lock:
            proc, self._proc = self._proc, None
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except (OSError, subprocess.SubprocessError):
                try:
                    proc.kill()
                except OSError:
                    pass
        if self._scan_thread is not None:
            self._scan_thread.join(timeout=2.0)
            self._scan_thread = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
