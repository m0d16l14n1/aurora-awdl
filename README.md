# aurora-awdl

AirDrop-like file sharing, clipboard/URL Handoff, AirPlay, and Wireless Second Display with
iPhones, iPads and Macs nearby for Aurora Linux, over AWDL (`awdl0`, the N1 chip's peer-to-peer
Wi-Fi link) and Bluetooth Low Energy.

## Highlights

- **Fast, O(1)-RAM streaming transfers:** streams multi-hundred-MB files directly to and from disk
  (DVZip, gzip, raw CPIO `odc`/`newc`) with live progress and atomic concurrent extraction.
- **Simultaneous multi-peer send & receive:** handles concurrent transfers to and from multiple
  iPhones, iPads and Macs at once, with dual concentric progress rings (outer blue = sending,
  inner green = receiving) and dual status lines when sending and receiving with the same device.
- **HTTPS + HTTP/3 over QUIC (`_asquic._udp`):** advertises and serves HTTP/3 alongside legacy
  HTTPS `8770`, with automatic fast fallback to HTTPS for unpaired Apple peers.
- **Known Devices / Contacts-Only mode:** persistent trust store (`/var/lib/aurora-awdl/trusted.json`)
  with **Off / Known Devices Only / Everyone** receive modes, **Accept & Trust**, per-device
  auto-accept, and BLE contact-hash wake configuration.
- **Bidirectional Clipboard & URL Handoff:**
  - Incoming URLs from iPhone/iPad/Mac copy to the Wayland/KDE clipboard and open directly in your
    default browser.
  - Incoming files and photos from trusted devices auto-copy to the Wayland clipboard
    (`text/uri-list` + `x-special/gnome-copied-files` + decoded `image/png`/`image/jpeg`), plus a
    1-click **Copy** button on every received transfer.
  - **Send Clipboard** sends copied files (Dolphin/file manager), screenshots/images (lands in
    iOS/macOS Photos), URLs (opens in Safari), or plain text.
- **Copy there, paste here:** what you copy on an iPhone, iPad or Mac of your own is on the clipboard
  here a moment later: text, pictures and files, with nothing to install on them. Needs your Apple
  account's identity files from a Mac; see [Shared clipboard](#shared-clipboard).
- **Wireless Second Display (Sidecar-like, no Apple ID required):** creates a native KDE Plasma 6
  virtual monitor (`RemoteDesktop` + `ScreenCast` PipeWire portal) secured by a one-time 256-bit
  pairing token (`HttpOnly; SameSite=Strict` cookie), pushed to an iPad over AWDL with Direct Touch,
  Trackpad mode, Right Click, and two-finger scroll.
- **AirPlay (AWDL + LAN):** discover AirPlay receivers, query `/server-info`, cast photos and
  videos via a built-in HTTP Range server, or run an AirPlay receiver on Linux.
- **Native KDE Plasma 6 panel popup & dynamic status icon:** anchored menu-bar popup widget
  (`org.aurora.awdl`) like Wi-Fi/Bluetooth, plus a dynamic colored tray icon (grey+slash Off, white
  On-idle, emerald Known Devices, blue Everyone, dual blue+green active transfer, amber badge for
  pending offers) in both Plasma 6 and `StatusNotifierItem` (`IconPixmap`) for Waybar/GNOME.

## Install

On an N1 Mac running Aurora Linux with a kernel that has `awdl0` (aurora-silicon/linux#3462),
Arch Linux ARM / Omarchy, Debian or Fedora:

```bash
curl -fsSL https://raw.githubusercontent.com/m0d16l14n1/aurora-awdl/main/install.sh | sudo bash
```

It installs the dependencies (Python 3 with PyGObject, GTK 4, libadwaita, iproute2, openssl, BlueZ,
polkit), the code into `/usr/lib/aurora-awdl` (including vendored `aioquic` when present), the
`aurora-awdl`, `aurora-awdld`, `aurora-awdl-gtk` and `aurora-awdl-applet-ctl` commands, the
service, D-Bus and polkit files, the app entry, the autostart entry, the native KDE Plasma 6 system
tray plasmoid (`/usr/share/plasma/plasmoids/org.aurora.awdl`), symbolic icons, and the udev rule
that keeps NetworkManager off `awdl0`. It lets the user who ran `sudo` use the service without a
polkit prompt, starts the service and puts the panel icon in the running session.

Remove it with `... | sudo bash -s -- --uninstall` (add `--purge` to drop the saved settings in
`/var/lib/aurora-awdl`). From a checkout: `sudo ./install.sh [--uninstall] [--no-deps]`. NixOS:
not with this script.

## Components

- **BLE wake & Continuity (`aurora_awdl/ble.py`)**: Encodes and parses BLE proximity wake and
  Continuity TLVs (`0x05`, `0x09`, `0x0A`, `0x0C`, `0x10`) and broadcasts wake advertisements via
  BlueZ `btmgmt` (supporting both everyone and contact-hash wakes).
- **AWDL interface management (`aurora_awdl/awdl.py`)**: Brings `awdl0` up (retrying `-EBUSY`
  during Wi-Fi scans), assigns its RFC 4291 EUI-64 IPv6 link-local address (`fe80::/64`), runs
  `NeighborLearner` (`AF_PACKET`) for non-EUI-64 link-local peers, and handles driver debugfs state.
- **Link-local mDNS (`aurora_awdl/mdns.py`)**: Zero-dependency RFC 6762/6763 DNS-SD advertiser and
  browser supporting `_airdrop._tcp`, `_asquic._udp`, `_airplay._tcp`, `_raop._tcp`,
  `_companion-link._tcp`, `_aurora-handoff._tcp`, and `_aurora-display._tcp` with A + AAAA records.
- **HTTPS & HTTP/3 transfer protocol (`aurora_awdl/http_proto.py`, `aurora_awdl/quic.py`,
  `aurora_awdl/archive.py`)**: Streaming IPv6 link-local TLS and QUIC/HTTP3 servers/clients for
  `/Discover`, `/Ask`, and `/Upload` with O(1)-RAM DVZip/gzip/CPIO streaming and concurrent
  per-upload tracking.
- **Trust store (`aurora_awdl/trust.py`)**: Persistent Known Devices matching (`SenderID` /
  certificate fingerprint), auto-accept flags, and contact-hash storage.
- **Handoff & Continuity (`aurora_awdl/continuity.py`)**: BLE Continuity scanner, `.webloc` and
  `/Ask` `Items` URL/text handoff helpers, and TLS clipboard/handoff service.
- **Shared clipboard (`aurora_awdl/clipboard.py`, `aurora_awdl/appleclip.py`, `aurora_awdl/wlclip.py`,
  `aurora_awdl/companion/`)**: the service of the session, the asking side of Apple's shared clipboard, a
  Wayland data-control client (no polling, no focus, content made when it is pasted), and the protocol
  core of [omclip](https://github.com/bydash-xyz/omclip) (MIT).
- **AirPlay (`aurora_awdl/airplay.py`)**: AWDL + LAN AirPlay discovery, `/server-info`, `/photo`,
  `/play` with HTTP Range serving, and AirPlay target receiver + BLE beacon.
- **Wireless Second Display (`aurora_awdl/sidecar.py`)**: KDE Plasma 6 `RemoteDesktop` +
  `ScreenCast` virtual monitor over PipeWire/GStreamer (with X11/Spectacle/uinput fallbacks),
  one-time token auth, and a zero-install iPad Safari client with Direct Touch and Trackpad modes.
- **Desktop app & Plasma 6 applet (`aurora_awdl/gtk_app.py`, `aurora_awdl/tray.py`,
  `aurora_awdl/applet_ctl.py`, `packaging/plasma/org.aurora.awdl/`)**: GTK 4 / libadwaita window,
  dynamic `StatusNotifierItem` (`IconPixmap`), and native KDE Plasma 6 panel popup.

## CLI Usage

```bash
# Inspect awdl0
aurora-awdl status

# Receive incoming files into ~/Downloads/AWDL
aurora-awdl receive --interface awdl0 --dir ~/Downloads/AWDL

# Discover nearby peers
aurora-awdl discover --interface awdl0

# Send files or folders (transport: auto, quic, or https)
aurora-awdl send --interface awdl0 --transport auto photo.jpg notes.md

# Handoff & BLE Continuity monitor
aurora-awdl handoff scan --duration 15
aurora-awdl handoff push-url https://example.com

# Shared clipboard (the AWDL app does the same while it runs)
aurora-awdl clipboard import ~/from-my-mac
aurora-awdl clipboard run

# Wireless Second Display (creates a KDE Plasma 6 virtual monitor)
aurora-awdl display discover
aurora-awdl display serve --extend --width 1920 --height 1200 --fps 30

# AirPlay (AWDL + LAN)
aurora-awdl airplay discover --timeout 8
aurora-awdl airplay info <host-or-ip>
aurora-awdl airplay send <host-or-ip> /path/to/video.mp4
aurora-awdl airplay receive --name "Aurora Linux"
```

## Testing with an iPhone, iPad or Mac

You need a Mac with an N1 Wi-Fi/Bluetooth chip running a kernel with the `awdl0` interface
(aurora-silicon/linux#3462), BlueZ and `iproute2`.

- **Receiving on Linux (iPhone/iPad/Mac → Linux):** works in both **Everyone** and **Known Devices
  Only** modes. In **Everyone**, click **Accept & Trust** once to save the peer; after that you can
  switch Linux to **Known Devices Only** for automatic acceptance and automatic clipboard copy of
  received photos, files and URLs.
- **Sending from Linux (Linux → iPhone/iPad/Mac):** on iPhone/iPad, set Settings > General >
  AirDrop > **Everyone for 10 Minutes** (screen unlocked). Note that iOS **Contacts Only** requires
  an Apple-signed identity validation record (`SenderRecordData`) issued by Apple's servers to
  accept incoming transfers, so iPhone/iPad must be on **Everyone for 10 Minutes** to receive from
  Linux; BLE contact hashes (entered in **Contact Emails / Phones**) still help wake nearby Apple
  devices.

Command-line quick test (run as root when not using `aurora-awdld`):

```bash
sudo python3 -m aurora_awdl.cli -v receive --auto-accept --dir /tmp/awdl-in
sudo python3 -m aurora_awdl.cli -v send --to-model iPhone -t 8 photo.jpg
sudo python3 -m aurora_awdl.cli -v send --to-model Mac -t 8 notes.md
```

If a Mac shows this machine but its send never starts or keeps saying Waiting while an iPhone gets
through, quit and reopen Finder on the Mac and try again.

When reporting kernel results, include your Mac model, the kernel commit, what was sent each way
and whether it arrived, and `sudo cat /sys/kernel/debug/apple_centauri/*/awdl_status` after the
transfer, with MAC addresses removed. Leave out file names and device names.

## Desktop App & Panel Popup ("AWDL")

![The AWDL window and its panel icon: a name with symbols, an incoming request answered from the panel menu, sent and received files, the menu](docs/awdl-ui.png)

- **Main window (`aurora-awdl-gtk`):**
  - **AWDL** power switch, editable **Name** (up to 63 printable characters), **Receiving** mode
    selector (**Off** / **Known Devices Only** / **Everyone**), and **Contact Emails / Phones** for
    BLE wake hashing.
  - **Nearby Devices** tiles: click a tile to pick files or drop files onto it; simultaneous send +
    receive with the same device renders **two concentric progress rings** (outer blue = sending,
    inner green = receiving) and two stacked status lines (`↑ %` / `↓ %`).
  - **Send Clipboard**: detects and queues copied files (`text/uri-list`), copied photos/screenshots
    (`Gdk.Texture`), URLs (`.webloc`), or text.
  - **Trusted Devices**: manage saved peers, toggle per-device auto-accept, or remove them.
  - **Wireless Second Display**: 1-click **Extend Screen** (KDE Plasma 6 virtual monitor) +
    **Send to Device** (pushes the one-time paired link straight to an iPad over AWDL).
  - **Recent Transfers**: live progress with speed and time left, Cancel, **Copy** (copies files/photos to the clipboard),
    **Open**, and **Show in Folder**.
- **KDE Plasma 6 panel popup (`org.aurora.awdl`):**
  - Anchored system-tray popup right next to Wi-Fi and Bluetooth (no separate window needed): toggle
    AWDL ON/OFF (or middle-click the icon), switch **Off / Known / Everyone**, answer incoming
    requests (**Accept / Trust / Decline**), see nearby devices with dual send/receive progress
    bars, trigger **Send Clipboard**, or open the full window.
  - Dynamic panel icon color: grey + slash (**Off**), white (**On · Receiving Off**), emerald
    (**Known Devices Only**), blue (**Everyone**), dual blue+emerald (**Active Transfer**), amber
    badge (**Incoming Request**).
  - On Waybar (Omarchy/Hyprland) and GNOME (AppIndicator), `tray.py` provides the same dynamic
    colored icon via `StatusNotifierItem` `IconPixmap` and a full dbusmenu.
- **System service (`aurora-awdld`):** runs as root on the system bus (`org.aurora.Awdl1`, polkit
  action `org.aurora.awdl.use`), receives files via user-owned `mover.py` into `~/Downloads`, and
  persists state in `/var/lib/aurora-awdl/{state,trusted}.json`.

## Shared clipboard

Copy on your iPhone, iPad or Mac, paste here. The devices are found on the local network and over
AWDL; both ways work with nothing installed on them. They answer only a device of their own account,
so this needs that account's identity in files that you bring from a Mac of yours:

| File | For |
| --- | --- |
| `rapport_identity.json`, `rapport_ids.json` | text (up to some 10 KB) |
| `certificate.pem`, `key.pem` | longer text, pictures, files |
| `validation_record.cms` | optional |

omclip's README explains what they are and where they come from; it involves changing security
settings of the Mac for a while, so decide for yourself. Then **Shared Clipboard > Import…** in the
AWDL window (or `aurora-awdl clipboard import FOLDER`). They are kept in
`~/.config/aurora-awdl/clipboard/apple`, readable by you only, and are never sent anywhere. Treat them
like a password: whoever has them can read the clipboard of your devices.

- A copy arrives within 2 seconds while a device is in use and within 15 after a quiet time. While
  Receiving is on, Bluetooth tells us at once.
- Up to 200 MB is fetched when you copy, so pasting is instant. More than that: use AirDrop.
- What a password manager copies keeps its mark, so that clipboard managers do not store it.
- Something you copied here meanwhile is not replaced by an older copy of a device that comes back.
- It needs a desktop with the data-control protocol (Plasma, Hyprland, Sway; not GNOME so far) and pauses
  while the screen is locked.
- The other way round, from here to an Apple device, is not possible like this: they only ask
  devices that their account knows. Use **Send Clipboard**.

## Packaging

- `packaging/80-centauri-awdl.rules`: Keeps `awdl0` unmanaged by NetworkManager.
- `packaging/aurora-awdl.service`: Systemd user unit for the command-line receiver.
- `packaging/{systemd,dbus,polkit,desktop,icons}/`: Desktop app, service, and Breeze-compatible
  symbolic icons.
- `packaging/plasma/org.aurora.awdl/`: Native KDE Plasma 6 system tray popup applet.

## Unit tests

```bash
python3 -m unittest discover -s tests -v
```

The tests need no radio, no root and no Apple device: transfers over HTTPS and HTTP/3, archives,
mDNS, BLE parsing, trust, the shared clipboard (in a KWin of its own, if there is one), the AirPlay
and second-display servers, and (`test_service.py`, in a
network namespace of its own) the service driven over D-Bus: sending folders, declining, cancelling
and switching off and on.

`tests/bench/bench_transfer.py` measures transfer speed over a link with a chosen delay, loss or
AWDL-like on/off pattern.

## End-to-end test (no radio)

`tests/e2e/run.sh` runs the desktop flow in a privileged container with real mouse clicks
(`xdotool`) over a `veth` pair standing in for `awdl0`, and `tests/e2e/systemd/run.sh` verifies
the `install.sh` systemd unit, polkit rules, and sandboxing:

```bash
docker build -t aurora-awdl-e2e tests/e2e
docker run --rm --privileged -v "$PWD:/src:ro" -v /tmp/out:/out aurora-awdl-e2e bash /src/tests/e2e/run.sh
```

## License

GPL-2.0-only, see `LICENSE`. Written for Aurora from public protocol descriptions and our own
captures of transfers between our own devices. It contains no vendor code, binaries or captured
data. `aurora_awdl/companion/` is from omclip, MIT, Copyright (c) 2026 Dash Shi; see the `LICENSE`
and `NOTICE.md` there.
