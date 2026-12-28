# From omclip

This folder is the protocol core of [omclip](https://github.com/bydash-xyz/omclip) in Rust, after its Python code: an
independent, open-source implementation of the receiving side of Apple's shared clipboard for Linux.

- Licence: MIT (see `LICENSE` in this folder), Copyright (c) 2026 Dash Shi. What was added or changed for aurora-awdl is
  GPL-2.0-only, which is why the files say `GPL-2.0-only AND MIT`.
- After: upstream commit `6dc6a8c` of 2026-12-25, `lib/omclip/`: `crypto.py`, `protocol.py`, `session.py`, `pasteboard.py`,
  `bulk.py`, `discovery.py`, `identity.py`, `credentials.py` and `backoff.py`.
- `fixtures/applearchive-1727.slice.aar` is from omclip's tests.
- omclip's application (its service, command, settings, Bluetooth part and `wl-copy`) is not here: `../clip/` does that.

## Credentials

Like omclip, this reads the user's own Apple identity from files that they bring from their own Mac
(`rapport_identity.json`, `rapport_ids.json`, `certificate.pem`, `key.pem`, `validation_record.cms`). No credential is
shipped, generated, extracted or committed here.

## Credits of omclip

omclip credits pyatv (OPACK, TLV8), the Secure Mobile Networking Lab of TU Darmstadt (OpenDrop, OWL, research on AirDrop),
the research community around Apple's Continuity and Rapport, and the OpenSSL project. That holds for this folder too.
