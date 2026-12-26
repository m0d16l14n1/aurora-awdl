# SPDX-License-Identifier: GPL-2.0-only
"""The name other devices show for this computer, and the DNS label derived from it.

The display name goes into the protocol's property lists as a string, so any printable Unicode
(commas, quotes, slashes, emoji, Cyrillic) is fine there; what must never reach it is control or
formatting characters, line breaks or an empty name. The DNS label (mDNS host name, the AWDL
ARPA label, the TLS certificate) is far stricter: ASCII letters, digits and hyphens, at most 63.
"""

from __future__ import annotations

import re
import time
import unicodedata

MAX_NAME_CHARS = 63

# Kept although they are format characters: they hold emoji sequences and some scripts together
_KEEP_FORMAT = {"‍", "‌"}


def printable(text: str) -> str:
    """One line of text without control and formatting characters, which can hide or reorder it."""
    text = unicodedata.normalize("NFC", text)
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in ("Zl", "Zp") or ch in "\t\n\r\v\f":
            out.append(" ")
        elif cat in ("Cc", "Cs", "Co", "Cn") or (cat == "Cf" and ch not in _KEEP_FORMAT):
            continue
        elif cat == "Zs":
            out.append(" ")
        else:
            out.append(ch)
    return re.sub(r" {2,}", " ", "".join(out)).strip()


def shown_name(name: object, fallback: str = "", limit: int = MAX_NAME_CHARS) -> str:
    """What another device calls itself or its files, fit to be shown: it can send anything."""
    # Cut before cleaning too: a name may be megabytes long
    text = printable(name[:4 * limit]) if isinstance(name, str) else ""
    return (text if len(text) <= limit else text[:limit - 1].rstrip() + "…") or fallback


RECEIVE_NAMES = {"off": "Off", "contacts": "Known Devices Only", "everyone": "Everyone"}


def time_limit(state: dict) -> str:
    """"until 14:32, then Known Devices Only", or "" where receiving has no time limit."""
    until = int(state.get("until") or 0)
    if not until:
        return ""
    after = RECEIVE_NAMES.get(str(state.get("lasting_mode")), "Off")
    return f"until {time.strftime('%H:%M', time.localtime(until))}, then {after}"


def clean_display_name(name: object) -> str:
    """The name as other devices will show it; ValueError if nothing usable is left."""
    if not isinstance(name, str):
        raise ValueError("The name must be text")
    text = printable(name)
    if not text:
        raise ValueError("The name can’t be empty")
    if len(text) > MAX_NAME_CHARS:
        raise ValueError(f"The name can be at most {MAX_NAME_CHARS} characters")
    return text


def dns_label(name: str, fallback: str = "aurora") -> str:
    """An ASCII host label for `name`: letters, digits and single hyphens, 1-63 long."""
    ascii_text = unicodedata.normalize("NFKD", name or "").encode("ascii", "ignore").decode()
    label = re.sub(r"[^A-Za-z0-9]+", "-", ascii_text).strip("-")[:63].strip("-")
    return label or fallback
