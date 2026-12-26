# SPDX-License-Identifier: GPL-2.0-only
"""Persistent Known Devices / Contacts-Only trust store for aurora-awdl.

Stores trusted devices (by stable SenderID, TLS certificate SHA-256 fingerprint, or
name/model) and user contact identifiers (email/phone strings hashed into BLE
proximity wake frames so nearby Apple devices in "Contacts Only" mode wake up).

Used across file sharing, URL/clipboard Handoff, Wireless Display, and AirPlay so
returning devices can connect securely without re-prompting or manual setup.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import logging
from pathlib import Path
import secrets
import threading
import time
from typing import Optional, Sequence

from .names import shown_name

LOG = logging.getLogger(__name__)

RECEIVE_MODES = ("off", "contacts", "everyone")


@dataclass
class TrustedDevice:
    """One known / trusted nearby device."""

    id: str
    name: str
    model: str = ""
    sender_id: str = ""
    cert_sha256: str = ""
    auto_accept: bool = True
    trusted_at: float = 0.0
    last_seen: float = 0.0

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "model": self.model,
            "sender_id": self.sender_id,
            "cert_sha256": self.cert_sha256,
            "auto_accept": bool(self.auto_accept),
            "trusted_at": int(self.trusted_at),
            "last_seen": int(self.last_seen),
        }


def make_device_key(sender_id: str = "", cert_sha256: str = "", name: str = "") -> str:
    """Derive a stable key for a device from its strongest available identifier."""
    if sender_id:
        return f"sid:{sender_id.strip().lower()}"
    if cert_sha256:
        return f"cert:{cert_sha256.strip().lower()[:32]}"
    digest = hashlib.sha256(name.strip().lower().encode("utf-8")).hexdigest()[:16]
    return f"name:{digest}"


def own_sender_id() -> str:
    """The SenderID we ask with: always the same on one machine, so that a receiver that trusts us
    ("Known Devices") knows us again. It does not give away the machine ID it is made from."""
    try:
        machine = Path("/etc/machine-id").read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        machine = ""
    if not machine:
        return secrets.token_hex(6)
    return hashlib.sha256(f"aurora-awdl-sender\0{machine}".encode()).hexdigest()[:12]


class TrustStore:
    """Thread-safe JSON-backed store of trusted devices and contact identifiers."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = Path(path) if path is not None else None
        self._lock = threading.RLock()
        self._devices: dict[str, TrustedDevice] = {}
        self._contacts: list[str] = []
        self._load()

    def _load(self) -> None:
        if self.path is None or not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            LOG.debug("could not read trust store %s: %s", self.path, exc)
            return
        if not isinstance(raw, dict):
            return
        with self._lock:
            for item in raw.get("devices", []):
                if not isinstance(item, dict) or not item.get("id"):
                    continue
                dev = TrustedDevice(
                    id=str(item["id"]),
                    name=str(item.get("name", "Device")),
                    model=str(item.get("model", "")),
                    sender_id=str(item.get("sender_id", "")),
                    cert_sha256=str(item.get("cert_sha256", "")),
                    auto_accept=bool(item.get("auto_accept", True)),
                    trusted_at=float(item.get("trusted_at", 0.0)),
                    last_seen=float(item.get("last_seen", 0.0)),
                )
                self._devices[dev.id] = dev
            contacts = raw.get("contacts", [])
            if isinstance(contacts, list):
                self._contacts = [str(c).strip() for c in contacts if str(c).strip()]

    def _save_locked(self) -> None:
        if self.path is None:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".json.tmp")
            payload = {
                "devices": [asdict(d) for d in self._devices.values()],
                "contacts": list(self._contacts),
            }
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            tmp.replace(self.path)
        except OSError as exc:
            LOG.debug("could not save trust store %s: %s", self.path, exc)

    def devices(self) -> list[TrustedDevice]:
        with self._lock:
            return sorted(self._devices.values(), key=lambda d: (d.name.lower(), d.id))

    def contacts(self) -> list[str]:
        with self._lock:
            return list(self._contacts)

    def set_contacts(self, contacts: Sequence[str]) -> list[str]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw in contacts:
            c = str(raw).strip()
            if c and c.lower() not in seen:
                seen.add(c.lower())
                cleaned.append(c)
        with self._lock:
            self._contacts = cleaned
            self._save_locked()
            return list(self._contacts)

    def trust(
        self,
        name: str,
        model: str = "",
        sender_id: str = "",
        cert_sha256: str = "",
        auto_accept: bool = True,
        device_id: Optional[str] = None,
    ) -> TrustedDevice:
        now = time.time()
        key = device_id or make_device_key(sender_id=sender_id, cert_sha256=cert_sha256, name=name)
        with self._lock:
            existing = self._devices.get(key)
            if existing is not None:
                existing.name = name or existing.name
                existing.model = model or existing.model
                if sender_id:
                    existing.sender_id = sender_id
                if cert_sha256:
                    existing.cert_sha256 = cert_sha256
                existing.auto_accept = bool(auto_accept)
                existing.last_seen = now
                dev = existing
            else:
                dev = TrustedDevice(
                    id=key,
                    name=name or "Known Device",
                    model=model,
                    sender_id=sender_id,
                    cert_sha256=cert_sha256,
                    auto_accept=bool(auto_accept),
                    trusted_at=now,
                    last_seen=now,
                )
                self._devices[key] = dev
            self._save_locked()
            return dev

    def untrust(self, device_id: str) -> bool:
        with self._lock:
            removed = self._devices.pop(device_id, None) is not None
            if removed:
                self._save_locked()
            return removed

    def match(
        self,
        sender_id: str = "",
        cert_sha256: str = "",
        name: str = "",
    ) -> Optional[TrustedDevice]:
        """Match an incoming device against the trust store (SenderID > cert > exact name)."""
        sid = sender_id.strip().lower()
        cert = cert_sha256.strip().lower()
        lname = shown_name(name).lower()
        with self._lock:
            if sid:
                for dev in self._devices.values():
                    if dev.sender_id and dev.sender_id.strip().lower() == sid:
                        dev.last_seen = time.time()
                        return dev
            if cert:
                for dev in self._devices.values():
                    if dev.cert_sha256 and dev.cert_sha256.strip().lower() == cert:
                        dev.last_seen = time.time()
                        return dev
            if lname:
                for dev in self._devices.values():
                    # Name-only match only applies to entries without a stronger bound ID.
                    if not dev.sender_id and not dev.cert_sha256 and shown_name(dev.name).lower() == lname:
                        dev.last_seen = time.time()
                        return dev
        return None
