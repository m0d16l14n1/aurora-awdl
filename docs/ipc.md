# How the interface talks to the AWDL service

The interface (`ui/`) needs a service that receives, sends and looks for devices. On Linux that is
`aurora-awdld` on the system bus (`org.aurora.Awdl1`). On Windows it is a Windows service behind a named
pipe. The methods, signals and fields are the same; this page describes the pipe.

## The pipe

- Name: `\\.\pipe\org.aurora.Awdl1`, byte mode. Make it with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so that no other
  program can have taken the name before, and with `PIPE_REJECT_REMOTE_CLIENTS`.
- Access: the users who are signed in at this computer, SYSTEM and administrators. Users have the rights `0x12019b`: reading
  and writing, but not `FILE_CREATE_PIPE_INSTANCE`, which would be to answer in the service's place. `GENERIC_WRITE` includes
  that one, so a program has to ask for these rights by number.
- A message is one line of JSON in UTF-8, ended by `\n`. A line can be up to 16 MiB long.
- Each call has a connection of its own. So do the events.

### A call

    → {"call": "SetReceiveMode", "args": ["everyone", 600]}
    ← {"ok": null}

or `{"error": "words for the user"}`. The connection closes after that. Two calls are different:

- `Browse [true]` looks for devices **for as long as its connection is open**. A program that ends or
  crashes stops the search with that. Several connections may ask for it at the same time.
- `SendPaths ["peer", ["C:\\Users\\…\\a.jpg", …]]` sends files and folders. The service opens them **as the
  user** (`ImpersonateNamedPipeClient`), never as itself: else anybody could send what only the
  system may read. It answers with the ID of the transfer once the files are open.

### The events

    → {"watch": true}
    ← {"all": {"state": {…}, "trusted": […], "contacts": […], "peers": […], "offers": […], "transfers": […]}}
    ← {"signal": "PeersChanged", "args": [[{…}, {…}]]}
    ← …

`all` is how things are now. Every change after it follows as a signal, without a gap. If the interface
does not read for a while, drop its connection: it connects again and gets a new `all`.

## Methods

| Method | Arguments | Answer |
|---|---|---|
| `SetEnabled` | on | |
| `SetReceiveMode` | `off`, `contacts` or `everyone`; seconds (0: until changed) | |
| `SetName` | name, 1–63 characters | the name |
| `Browse` | on | |
| `Answer` | offer ID, accept | was it still there |
| `AnswerAndTrust` | offer ID, accept, trust | was it still there |
| `UntrustDevice` | device ID | |
| `SetContacts` | list of mail addresses and phone numbers | the list |
| `SendPaths` | peer ID, list of paths | transfer ID |
| `SendText` | peer ID, text or link, title | transfer ID |
| `Cancel` | transfer ID | |
| `ClearFinished` | | |

A time limit on `everyone` ends by itself, and a restart of the service must not make it permanent.

## Signals

`StateChanged [state]`, `PeersChanged [peers]`, `OfferAdded [offer]`, `OfferClosed [offer ID, outcome]` (`expired`
when nobody answered, `gone` when the sender gave up), `TransferChanged [transfer]`, `TransfersCleared []` (those that are over left the list), `TrustedChanged [devices]`,
`RequestRefused [sender, kind]` (a device wanted to send, but only known ones may; a few in ten minutes at most),
`HandoffReceived [item]`.

## Fields

- **state**: `available` (there is a radio for it), `wanted` (the switch), `enabled` (it runs), `status` (`on`, `off`,
  `starting`, `error`, `unavailable`), `detail` (why not, for the user), `receive_mode`, `until` (Unix time, 0: no limit), `name`.
- **peer**: `id`, `name`, `model`, `kind` (`phone`, `tablet`, `laptop`, `desktop`, `computer` or `other`), `resolved` (it can be sent to),
  `silent` (it is near, but does not answer), `takes_files`.
- **offer**: `id`, `sender`, `model`, `kind`, `trusted`, `files` (`[{name, type}]`: of more than 100 only some, one of each type
  and ending among them), `count` (how many files there are), `total` (bytes), `icon` (a preview, JPEG or PNG in base64),
  `expires_in` (seconds).
- **transfer**: `id` (not used again, not even after a restart of the service), `direction` (`in`, `out`), `peer`, `peer_id`,
  `files` (names), `count` (how many there are; `files` may have fewer), `state` (`waiting`, `sending`, `receiving`, `done`,
  `declined`, `cancelled`, `failed`), `done` and `total` (bytes), `error`, `paths` (where received files are). Received files that
  could not all be saved make it `failed`, with those that were in `paths`; the rest is tried again later, and it may still
  become `done`.
- **trusted device**: `id`, `name`, `model`, `auto_accept`.

## Trying it

The interface runs without a service: `AWDL.exe --demo`. `AURORA_AWDL_BACKEND` names another pipe.
`tests/test_pipe.py` has the smallest service that works.
