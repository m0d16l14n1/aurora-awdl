# Vendored code: omclip protocol core

This directory contains a vendored, **unmodified** copy of the protocol core of
**omclip** — an independent, open-source implementation of Apple's
Continuity / Universal Clipboard receive path for Linux.

- Upstream: https://github.com/bydash-xyz/omclip
- Licence: MIT (see `LICENSE` in this directory), Copyright (c) 2026 Dash Shi
- Vendored on: 2026-12-25, from upstream commit `6dc6a8c`

## Files taken verbatim

`crypto.py`, `protocol.py`, `session.py`, `pasteboard.py`, `bulk.py`,
`discovery.py`, `identity.py`, `credentials.py`, `paths.py`, `backoff.py`.

These are copied byte-for-byte from `lib/omclip/` so the port stays faithful and
easy to re-sync. The vendored tests under `tests/companion/` differ from
upstream only in their import lines, plus one dropped class that tests omclip's
own daemon (see that directory's `_support.py`).

## What was NOT vendored

omclip's application layer — `daemon.py`, `cli.py`, `settings.py`, `state.py`,
`status.py`, `log.py`, `peer.py`, `clipboard.py` (its `wl-copy`/`wl-paste` sink),
`ble.py`, `bluetooth.py`, `omdrop.py`, `duration.py` — is replaced by
aurora-awdl's own integration:

- the Wayland clipboard sink is `aurora_awdl.wlclip` (not `wl-copy`);
- the orchestration is `aurora_awdl.appleclip`, the session's service `aurora_awdl.clipboard`.

## Credentials

Like omclip, these modules read the user's own Apple identity from files the user
supplies from their own Mac (`rapport_identity.json`, `rapport_ids.json`,
`certificate.pem`, `key.pem`, `validation_record.cms`). Nothing here ships,
generates, extracts or commits any credential; `paths.py`'s default locations are
only defaults — aurora-awdl passes explicit directories.

## Upstream acknowledgements carried along

omclip credits pyatv (OPACK/TLV8), the TU Darmstadt Secure Mobile Networking Lab
(OpenDrop / OWL / AirDrop research), the Apple Continuity / Rapport research
community, and the OpenSSL project. Those credits apply to this vendored code too.
