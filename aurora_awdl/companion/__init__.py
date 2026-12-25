# SPDX-License-Identifier: MIT
"""Apple Continuity / Universal Clipboard receive core (vendored, MIT).

These modules let this machine act as one of the user's own Apple devices toward
their Mac and iPhone, so a copy made there (⌘C) lands on the Linux clipboard with
no software installed on the Apple side. They speak rapportd / CompanionLink
(Pair-Verify, encrypted OPACK, `com.apple.handoff.payload-request`) over the LAN
and over `awdl0`, and decode both the inline pasteboard and the bulk (file/image)
stream.

Provenance and licence: see NOTICE.md. This is an unmodified vendored copy of the
protocol core of omclip (https://github.com/bydash-xyz/omclip, MIT, (c) 2026
Dash Shi); omclip's own daemon/CLI/UI/settings are not vendored — aurora-awdl
drives these modules from `aurora_awdl.appleclip` instead.

The receive direction only: Linux -> Apple over Apple's own clipboard is not
possible (a self-minted identity is not an Apple-account device). For the Linux
-> Mac direction aurora-awdl uses its own paired path (`aurora_awdl.clipshare`).

Nothing here needs the `cryptography` package: `crypto` carries first-party
X25519 / ChaCha20-Poly1305 / HKDF-SHA512 / Ed25519 / OPACK / TLV8, and borrows
the system libcrypto's ChaCha20 through ctypes only as a fast path.
"""

from . import backoff, credentials, discovery, identity, pasteboard  # noqa: F401
from .identity import Identity, load as load_identity  # noqa: F401
from .pasteboard import Decision, decide, parse_pasteboard_archive  # noqa: F401
from .session import Session  # noqa: F401

__all__ = [
    "backoff", "credentials", "discovery", "identity", "pasteboard",
    "Identity", "load_identity", "Decision", "decide",
    "parse_pasteboard_archive", "Session",
]
