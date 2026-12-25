"""Shared test helpers for the vendored Continuity core. Offline only.

These tests are omclip's own tests for its protocol core, kept as faithful as
possible: the only change to each test file is that `from omclip import X` is
served by the vendored package `aurora_awdl.companion`. That aliasing is set up
here (importing this module first, exactly as upstream does), so the test bodies
are upstream's. One file was trimmed: `test_bulk.py` lost its `DaemonWiring` class,
which tests omclip's own daemon (not vendored; ours is `aurora_awdl.appleclip`). See `aurora_awdl/companion/NOTICE.md` for provenance.
"""

import os
import plistlib
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
# repo root (…/aurora-awdl) so `import aurora_awdl` resolves
ROOT = os.path.dirname(os.path.dirname(HERE))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

# Serve `from omclip import X` from the vendored package, so the test files below
# need no edits beyond dropping references to modules we did not vendor.
import aurora_awdl.companion as _cont  # noqa: E402
from aurora_awdl.companion import (backoff, bulk, credentials, crypto,  # noqa: E402,F401
                                    discovery, identity, paths, pasteboard,
                                    protocol, session)

sys.modules.setdefault("omclip", _cont)
for _name in ("backoff", "bulk", "credentials", "crypto", "discovery", "identity",
              "paths", "pasteboard", "protocol", "session"):
    sys.modules.setdefault("omclip." + _name, getattr(_cont, _name))

# Never read this machine's live AWDL peer table or write the real phone memory or
# ~/Downloads: point every such default at a directory the test process owns.
_SCRATCH = tempfile.mkdtemp(prefix="aurora-companion-tests-")
discovery.AWDL_PEERS_FILE = os.path.join(_SCRATCH, "no-awdl-peers.json")
paths.PHONE_FILE = os.path.join(_SCRATCH, "phone.json")
paths.BULK_DIR = os.path.join(_SCRATCH, "bulk")
paths.DEFAULT_DOWNLOAD_DIR = os.path.join(_SCRATCH, "downloads")


# --------------------------------------------------------------------------
# UASharedPasteboardInfoWrapper fixtures (NSKeyedArchiver, as the peer sends it)
# --------------------------------------------------------------------------

def _type_info(info):
    out = {"UASharedPasteboardTypeInfoOffsetKey": info.get("offset", 0),
           "UASharedPasteboardTypeInfoSizeKey": info.get("size", 0),
           "UASharedPasteboardTypeInfoPrefRepKey": 1 if info.get("preferred") else 0}
    if info.get("data_file") is not None:
        out["UASharedPasteboardTypeInfoDataFileKey"] = info["data_file"]
    if info.get("uuid") is not None:
        out["UASharedPasteboardTypeInfoUUIDKey"] = info["uuid"]
    return out


def pasteboard_archive(items=None, extra=b"", data_size=None, extra_type=0,
                       protocol_version=0, null_root=False):
    """Build an `rActPayload`-shaped archive."""
    if null_root:
        return plistlib.dumps({"$version": 100000, "$archiver": "NSKeyedArchiver",
                               "$top": {"root": "$null"},
                               "$objects": ["$null"]}, fmt=plistlib.FMT_BINARY)
    objects = ["$null", None, None]
    item_uids = []
    for item in items or []:
        types_map = {}
        for uti, info in item.items():
            types_map[uti] = plistlib.UID(len(objects))
            objects.append(_type_info(info))
        item_uids.append(plistlib.UID(len(objects)))
        objects.append({"UASharedPasteboardItemInfoTypesKey": types_map})
    objects[2] = {"UASharedPasteboardInfoItemsKey": item_uids,
                  "UASharedPasteboardInfoDataSizeKey": (len(extra) if data_size is None
                                                        else data_size)}
    objects[1] = {"UASharedPasteboardInfoWrapperPBInfoKey": plistlib.UID(2),
                  "UASharedPasteboardInfoWrapperExtraDataKey": bytes(extra),
                  "UASharedPasteboardInfoWrapperExtraTypeKey": extra_type,
                  "UASharedPasteboardInfoWrapperProtocolVersionKey": protocol_version}
    return plistlib.dumps({"$version": 100000, "$archiver": "NSKeyedArchiver",
                           "$top": {"root": plistlib.UID(1)},
                           "$objects": objects}, fmt=plistlib.FMT_BINARY)


def inline_text(text, uti="public.utf8-plain-text", preferred=True):
    """The common case: one text representation, fully inlined."""
    data = text.encode()
    return pasteboard_archive([{uti: {"offset": 0, "size": len(data), "preferred": preferred}}],
                              extra=data)


def bulk_descriptor(unique_id="UID-1", manager_id="MGR", client_id="CLI", bonjour="host.local"):
    """The `author_data` descriptor bulk mode puts in `extraData` (~324 bytes)."""
    return plistlib.dumps({
        "author_data": plistlib.dumps({"unique_id": unique_id, "manager_id": manager_id,
                                       "client_id": client_id}, fmt=plistlib.FMT_BINARY),
        "bonjour_name": bonjour,
        "message_version": 1,
    }, fmt=plistlib.FMT_BINARY)
