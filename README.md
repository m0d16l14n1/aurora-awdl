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
  with **Off / Known Devices Only / Everyone for 10 Minutes / Everyone** receive modes, **Accept & Trust**, per-device
  auto-accept, and BLE contact-hash wake configuration.
- **Bidirectional Clipboard & URL Handoff:**
  - Incoming URLs from iPhone/iPad/Mac copy to the Wayland/KDE clipboard and open directly in your
    default browser.
  - Incoming files and photos from trusted devices auto-copy to the Wayland clipboard
    (`text/uri-list` + `x-special/gnome-copied-files` + decoded `image/png`/`image/jpeg`), plus a
    1-click **Copy** button on every received transfer.
  - **Paste** in the window sends copied files (Dolphin/file manager), screenshots/images (lands in
    iOS/macOS Photos), URLs (opens in Safari), or plain text.
- **Copy on one, paste on the other:** share the clipboard with a Mac both ways: text, pictures, files
  and folders. Needs a small helper on the Mac and one pairing, no Apple account. What you copy on an
  iPhone, iPad or Mac can also be pasted here with nothing installed on them, if you bring your Apple
  account's identity files from a Mac. See [Shared clipboard](#shared-clipboard).
- **Wireless Second Display (Sidecar-like, no Apple ID required):** creates a native KDE Plasma 6
  virtual monitor (`RemoteDesktop` + `ScreenCast` PipeWire portal) secured by a one-time 256-bit
  pairing token (`HttpOnly; SameSite=Strict` cookie), pushed to an iPad over AWDL with Direct Touch,
  Trackpad mode, Right Click, and two-finger scroll.
- **AirPlay (AWDL + LAN):** discover AirPlay receivers, query `/server-info`, cast photos and
  videos via a built-in HTTP Range server, or run an AirPlay receiver on Linux.
- **One fast interface for every desktop:** a window, a popup at the panel and an icon, written in Rust and
  Qt Quick. The same popup is a native widget in KDE Plasma 6, opens from the icon in Waybar on Hyprland and
  Sway, and is built for Windows 11 on ARM too, where the service is still missing. See
  [Window, popup and panel icon](#window-popup-and-panel-icon).

![The AWDL window: devices nearby with rings around them while files go to and fro, and the recent transfers](docs/ui-window.png)

## Install

On an N1 Mac running Aurora Linux with a kernel that has `awdl0` (aurora-silicon/linux#3462),
Arch Linux ARM / Omarchy, Debian or Fedora:

```bash
curl -fsSL https://raw.githubusercontent.com/m0d16l14n1/aurora-awdl/main/install.sh | sudo bash
```

It installs what is needed (Qt 6, BlueZ, polkit, and fuse3 for files in the shared clipboard), the `aurora-awdl`,
`aurora-awdld` and `aurora-awdl-ui` commands, the service, D-Bus and polkit files, the app entry, the autostart entry, the
widget for KDE Plasma 6 (`/usr/share/plasma/plasmoids/org.aurora.awdl`), symbolic icons, and the udev rule
that keeps NetworkManager off `awdl0`. It also tells the Wi-Fi driver to make `awdl0`
(`options apple_centauri awdl_enable=1` in `/etc/modprobe.d/aurora-awdl.conf`), which takes a restart
the first time, and adds "Send with AWDL" to Dolphin, Nautilus (with `nautilus-python`), Nemo and
Thunar. It lets the user who ran `sudo` use the service without a
polkit prompt, starts the service and puts the panel icon in the running session.

The service, the command and the window are built on your computer, in a few minutes and as your own user. That needs
Rust 1.89 or newer, and for the window Qt 6.8 and CMake. Arch and Fedora have them. Debian 13 has an older Rust: install
[rustup](https://rustup.rs) first. If the service can't be built, nothing is changed; if only the window can't be, the
rest is installed all the same.

The second display also needs GStreamer, which the script does not install:

| | |
|---|---|
| Arch | `gstreamer gst-plugins-base gst-plugins-good gst-plugin-pipewire` |
| Debian | `gstreamer1.0-tools gstreamer1.0-plugins-base gstreamer1.0-plugins-good gstreamer1.0-pipewire` |
| Fedora | `gstreamer1 gstreamer1-plugins-base gstreamer1-plugins-good pipewire-gstreamer` |

Without it, and on desktops that cannot add a monitor, it shows the screen itself if `ffmpeg` (X11) or `spectacle` is there.

Remove it with `... | sudo bash -s -- --uninstall` (add `--purge` to drop the saved settings in
`/var/lib/aurora-awdl`). From a checkout: `sudo ./install.sh [--uninstall] [--no-deps] [--no-window]`; with
`AWDL_SERVICE_BUILD=DIR` and `AWDL_UI_BUILD=DIR` it takes finished builds of the service and the window. NixOS: not with this script.

### When it does not work

```bash
aurora-awdl doctor
```

It looks at everything AWDL needs (the Wi-Fi driver, `awdl0`, the service, Bluetooth, the firewall)
and says what to do about what is missing. It changes nothing and needs no root. A firewall has to let
in TCP and UDP 8770 and UDP 5353 on `awdl0`; the doctor has the commands for ufw and firewalld.

## Components

- **The service and the command (`service/`)**: one Rust crate, `aurora-awdld` and `aurora-awdl`:
  - `engine.rs`: AWDL on and off, the devices nearby, requests, transfers both ways and several at once.
  - `http.rs`, `quic.rs`, `h3.rs`, `tls.rs`: the same transfer over HTTPS and over HTTP/3.
  - `archive.rs`, `upload.rs`: DVZip, gzip and CPIO as a stream, without a copy of the files in memory.
  - `mdns.rs`, `dns.rs`: announces this computer on `awdl0` and finds the others (RFC 6762/6763).
  - `ble.rs`, `bluetooth.rs`, `bluez.rs`: wakes devices nearby over Bluetooth, and hears when they do.
  - `link.rs`: the interface: on and off, its address, the neighbours, what the driver says.
  - `trust.rs`: the known devices. `outbox.rs`, `user.rs`, `mover.rs`: files between the service, which is root, and
    a user: opened by them for sending, and moved into their Downloads with their rights.
  - `handoff.rs`: links and texts between two Linux computers with the same passphrase.
  - `clip/`: the shared clipboard. `lan.rs`, `pair.rs`, `share.rs`: the Linux side of a paired Mac, pairing and pinned
    TLS. `apple.rs`: asks Apple devices for theirs. `wayland.rs`: a data-control client (no polling, no focus, content
    made when it is pasted). `mount.rs`: a FUSE folder whose files come over the network when they are read.
  - `companion/`: Apple's side of that, after [omclip](https://github.com/bydash-xyz/omclip) (MIT).
  - `airplay.rs`: finds AirPlay receivers over AWDL and in the local network, shows photos and videos on them, and is one.
  - `sidecar.rs`: the second display: a virtual monitor of KDE Plasma 6 over PipeWire and GStreamer (or X11, Spectacle
    and uinput), a token that works once, and the page for the iPad's Safari with touch and trackpad.
  - `session.rs`: runs the shared clipboard and the second display for the window, as the user.
- **The helper on a Mac (`mac/`)**: the other side of a paired Mac. Python 3.9 and its standard library, so that nothing
  has to be built there.
- **Window, popup and panel icon (`ui/`, `packaging/plasma/org.aurora.awdl/`)**: Rust for everything that is
  not drawing, QML for what is seen, a thin C++ layer between. [docs/ui.md](docs/ui.md) explains it, [docs/ipc.md](docs/ipc.md) the way to the service.

## CLI Usage

`on`, `off`, `discover` and `send` go through the service: they need no root and work next to the
window. With several devices nearby and no `--to`, `send` asks which one. It ends with 0 once the
files have arrived, 1 if they did not, and Ctrl-C takes the request back.

```bash
# Find out why it does not work
aurora-awdl doctor

# Inspect awdl0 and the service
aurora-awdl status

# Turn AWDL on or off, list the devices nearby, send
aurora-awdl on
aurora-awdl discover
aurora-awdl send --to "Anna" photo.jpg notes.md some-folder
aurora-awdl send --to "Anna" --text https://example.com

# Handoff & BLE Continuity monitor
aurora-awdl handoff scan --timeout 15
aurora-awdl handoff push-url https://example.com
aurora-awdl handoff daemon   # text and links between two Linux computers with the same passphrase

# Shared clipboard (the AWDL app does the same while it runs)
aurora-awdl clipboard pair
aurora-awdl clipboard import ~/from-my-mac
aurora-awdl clipboard run

# Wireless Second Display (creates a KDE Plasma 6 virtual monitor)
aurora-awdl display discover
aurora-awdl display serve --width 1920 --height 1200 --fps 30

# AirPlay (AWDL + LAN)
aurora-awdl airplay discover --timeout 8
aurora-awdl airplay info <host-or-ip>
aurora-awdl airplay send --target <name-or-ip> /path/to/video.mp4
sudo aurora-awdl airplay receive --name "Aurora Linux"  # photos go to AirPlay in your Downloads
```

It saves photos as you, not as root. A folder that an older version made with `--dir` belongs to root and is
refused now; make it yours with `sudo chown -R "$USER": FOLDER`.

## Testing with an iPhone, iPad or Mac

You need a Mac with an N1 Wi-Fi/Bluetooth chip running a kernel with the `awdl0` interface
(aurora-silicon/linux#3462) and BlueZ.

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

If a Mac shows this machine but its send never starts or keeps saying Waiting while an iPhone gets
through, quit and reopen Finder on the Mac and try again.

When reporting kernel results, include your Mac model, the kernel commit, what was sent each way
and whether it arrived, and `sudo cat /sys/kernel/debug/apple_centauri/*/awdl_status` after the
transfer, with MAC addresses removed. Leave out file names and device names.

## Window, popup and panel icon

![The popup: who may send, a request to answer, the devices nearby](docs/ui-popup.png)

Click the icon in the panel for the popup, or open **AWDL** for the window. Both show the same:

- **The switch and who may send:** **Nobody**, **Known** devices (let in without asking) or **Everyone** (each
  request asks first). It stays until you change it. The menu of the panel icon also has **Everyone, for 10 minutes**,
  after which what was set before holds again (**Known**, if that was Everyone).
- **A request** stands on top with what it is: **Decline**, **Accept & trust**, **Accept**. With everything closed, a
  notification has the same buttons.
- **Devices nearby:** drop files on one, or click it to choose some. **Choose files**, **Paste** (files, a picture, a
  link or text from the clipboard) and files dropped beside the devices wait at the bottom until you choose a device.
  A ring shows the progress: blue for sending, green for receiving, two rings for both at once.
- **Recent** transfers with speed and time left. Received files can be opened, shown in their folder or
  copied; what was declined or failed can be tried again.
- **Settings:** the name others see, starting at sign-in, known devices, the addresses that wake your own devices, the
  shared clipboard and the second display.

It follows the light or dark look and the accent colour of the desktop, and works with the keyboard. In the
background it needs about 17 MB.

| Desktop | |
| --- | --- |
| KDE Plasma 6 | A widget in the system tray, next to Wi-Fi and Bluetooth. A middle click turns AWDL on or off |
| Hyprland, Sway and others with layer-shell | The icon in Waybar opens the popup in its corner (needs `layer-shell-qt`) |
| GNOME | The icon needs the AppIndicator extension; it opens the window |
| Windows 11 on ARM | The icon in the notification area opens the popup above the clock. Windows puts a new icon behind the arrow there: drag it out once. There is no service for Windows yet, so it cannot send or receive there; what can be tried is the interface, [built from source](docs/ui.md#windows) |

The icon is two rings that overlap. It shows who may send (grey and not filled, green, blue), a transfer, and an amber dot
for a request.

The service behind it (`aurora-awdld`) runs as root on the system bus (`org.aurora.Awdl1`, polkit
action `org.aurora.awdl.use`), receives files into `~/Downloads` of the user, with a process that runs as them, and
persists state in `/var/lib/aurora-awdl/{state,trusted}.json`. AWDL stays on until it is
turned off: after a start that failed, or when `awdl0` is lost, it starts again by itself. While
files are on their way the computer does not fall asleep on its own.

## Shared clipboard

There are two ways, and they can be used together. Both need a desktop with the data-control protocol
(Plasma, Hyprland, Sway; not GNOME so far). What a password manager copies is not told to anybody.
Something you copied meanwhile is not replaced by an older copy of a device that comes back.

### Both ways with a Mac

1. Here: **Settings > Pair a Mac** in the AWDL window (or `aurora-awdl clipboard pair`).
2. On the Mac, in the same network, in Terminal:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/m0d16l14n1/aurora-awdl/main/mac/install.sh | bash
   ```

3. Both show a number of six digits. If it is the same one, say so on both.

From then on, copy on one and paste on the other.

- Text is there at once, a picture as soon as it has come over. Files and folders copied on the Mac can be
  pasted here at any size: they come over while you paste. Finder cannot wait like that, so files copied here
  are sent to the Mac when you copy them, up to 200 MB; for more, use AirDrop.
- The helper needs macOS with Python 3.9 or newer; Apple's Command Line Tools have it, and the installer asks
  for them if they are missing. It runs as you, starts at login, and is in `~/.local/share/aurora-clip`.
  macOS may ask to let `python3` use the local network, and to let it read a folder like Documents when you
  copy files from there. If the Mac stays "Not reachable", look for `python3` in System Settings > Privacy &
  Security > Local Network.
- `python3 ~/.local/share/aurora-clip/mac/aurora-clip.py status` on the Mac tells how it is going, its log is
  `~/Library/Logs/aurora-clip.log`. To remove it, run the command above with `| bash -s -- --uninstall`.
- The Mac calls this computer (TCP port 8774, or another one if that is taken; found over mDNS), and only
  while there is a paired device does anything listen. All of it is TLS with the two certificates that
  were compared when you paired. A firewall here has to let that port and mDNS (UDP 5353) in.

### From an iPhone, iPad or Mac, with nothing installed there

The devices are found on the local network and over AWDL. They answer only a device of their own account,
so this needs that account's identity in files that you bring from a Mac of yours:

| File | For |
| --- | --- |
| `rapport_identity.json`, `rapport_ids.json` | text (up to some 10 KB) |
| `certificate.pem`, `key.pem` | longer text, pictures, files |
| `validation_record.cms` | optional |

omclip's README explains what they are and where they come from; it involves changing security
settings of the Mac for a while, so decide for yourself. Then **Settings > Apple Account > Import…** in the
AWDL window (or `aurora-awdl clipboard import FOLDER`). They are kept in
`~/.config/aurora-awdl/clipboard/apple`, readable by you only, and are never sent anywhere. Treat them
like a password: whoever has them can read the clipboard of your devices.

- A copy arrives within 2 seconds while a device is in use and within 15 after a quiet time. While
  Receiving is on, Bluetooth tells us at once.
- Up to 200 MB is fetched when you copy, so pasting is instant. More than that: use AirDrop.
- What a password manager copied there keeps its mark, so that clipboard managers here do not store it.
- It pauses while the screen is locked.
- The other way round, from here to an Apple device, is not possible like this: they only ask
  devices that their account knows. Pair the Mac, or send it with **Paste**.

## Packaging

- `packaging/80-centauri-awdl.rules`: Keeps `awdl0` unmanaged by NetworkManager.
- `packaging/{systemd,dbus,polkit,desktop,icons}/`: App entry, service, and Breeze-compatible
  symbolic icons.
- `packaging/plasma/org.aurora.awdl/`: The widget for KDE Plasma 6. It shows the parts of `ui/qml`.
- `service/`: The service and the command. `cargo build --release --locked --bins` in that folder.
- `ui/CMakeLists.txt`: The window. `cmake -S ui -B build -G Ninja && ninja -C build`, then
  `cmake --install build --prefix /usr`.

## Unit tests

```bash
(cd service && cargo test && cargo build --bins --examples)
(cd ui/core && cargo test)
python3 -m unittest discover -s tests -v
```

The tests need no radio, no root and no Apple device. Those in Rust: transfers over HTTPS and HTTP/3, archives,
mDNS, BLE parsing, trust, the shared clipboard (in a KWin of its own, if there is one), the AirPlay
and second-display servers. `service/tests/all/answers.jsonl` has what version 2.0, which was in Python, answered
to some 2,700 questions, and what the Rust code has to answer too.

Those in Python use the built programs: `test_service.py`, in a network namespace of its own, drives the service over
D-Bus with another device nearby (`service/examples/device.rs`): sending folders, declining, cancelling
and switching off and on, also from the core of the window. `test_mac_clip.py` puts the helper of a paired Mac at the
other end, with a stand-in for its pasteboard; `test_mac_helper.py` tests that helper by itself.

For the window: `ui/core/tests` has what it shows and does, `test_desk.py` the icon, its menu and the notifications,
`test_pipe.py` the way to a service on Windows, `test_install.py` the installer in a root of its own (it changes
nothing here), and `ui/tests` the clicks:

```bash
QT_QPA_PLATFORM=offscreen qmltestrunner -import build/qml -input ui/tests
```

`tests/bench/bench_transfer.py` measures transfer speed over a link with a chosen delay, loss or
AWDL-like on/off pattern. It needs `cargo build --release --example share` in `service/`.

## Test of the installed service (no radio)

`tests/e2e/systemd/run.sh` installs the service in a container with systemd and checks its unit, the polkit rules, its
sandbox, and a transfer each way over a `veth` pair standing in for `awdl0`. How to run it is at its top.

## License

GPL-2.0-only, see `LICENSE`. Written for Aurora from public protocol descriptions and our own
captures of transfers between our own devices. It contains no vendor code, binaries or captured
data. `service/src/companion/` is after omclip, MIT, Copyright (c) 2026 Dash Shi; see the `LICENSE`
and `NOTICE.md` there.
