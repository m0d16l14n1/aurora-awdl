# How the interface is built

One program for the window, the popup at the panel and the panel icon, on Linux and Windows, and the same
parts as a Plasma widget.

```
 ui/qml      what you see                          QML, the same files everywhere
    |  properties, lists, Awdl.call(name, args)
 ui/src      holds the two together                C++: windows, tray on Windows, lists for QML
    |  JSON over three C functions (awdl_core.h)
 ui/core     everything that is not drawing        Rust: state, texts, transfers, notifications
    |  D-Bus (Linux) or a named pipe (Windows)
 aurora-awdld   the service                        docs/ipc.md
```

The core starts `aurora-awdl session` on Linux (`service/src/session.rs`; the command beside `aurora-awdl-ui`, or what
`AURORA_AWDL_SESSION` names), a process for the shared clipboard and the second display. Without it the interface works and
does not show those two.

Rules that keep it like that:

- QML has no logic about transfers, modes or texts with numbers. It shows what the core gives out.
- A test of the core needs no window (`ui/core/tests`); a test of a click needs no service (`ui/tests`, `--demo`).
- The core never waits for the interface, and the interface never waits for the core: every call is a message, and
  what it changed comes back as an event.
- Nothing runs while nothing happens: no polling, no timer without a reason. Animations stop when nobody sees them.

## Trying it out

```bash
cmake -S ui -B build -G Ninja && ninja -C build
export QML_IMPORT_PATH=$PWD/build/qml
build/aurora-awdl-ui --demo          # invented devices, no service needed
build/aurora-awdl-ui --demo=offer --popup --dark
```

`--demo=` knows `main`, `offer`, `busy`, `empty`, `off`, `starting` and `error`, which stand still. More for makers:
`--shot=FILE` saves a picture and ends (`--size=WxH`, `--after=MS`, `--dark`, `--light`), `--alone` does not hand over to
a running AWDL. `AURORA_AWDL_BACKEND` is `demo`, `session` (the service on the session bus, for tests) or the path of a
socket that speaks `docs/ipc.md`.

## Events: from the core

Each is a JSON object; `t` says what it is.

| `t` | With | Meaning |
| --- | --- | --- |
| `part` | `name`, `v` | A part of what is seen changed: `main`, `pending`, `clip`, `display`, `contacts`, `tray` (Windows) |
| `list` | `name`, `rows` | A list changed: `peers`, `offers`, `transfers`, `trusted`. Rows have a `key`; `RowModel` turns the difference into moves, so that a row keeps its place and its animation |
| `toast` | `text`, `button`? | One line in the window; the button has `key`, `action`, `label` for the call `notice` |
| `window` | `page`, `token`, `x`, `y` | Open `main`, `settings` or the `popup` (at that point of the screen) |
| `choose` | `folder`, `title`, `accept` | Show a dialog for files (or a folder) and call `chosen`. Only on Windows and where the desktop's portal has none: else the core asks the desktop itself |
| `chosen` | | Files wait for a device: show the devices again |
| `paste` | | Read the clipboard and call `pick` |
| `open` | `url`, `token` | Open a link or a file |
| `launch` | `args` | Start `aurora-awdl-ui` with these arguments. Only from Plasma's widget: what it could not send goes to the program next to it, which notifies (`--failed ID FILES…`, see `args`) |
| `pair`, `pair_end` | `name`, `digits` | A Mac wants to share the clipboard: show the number; it is over |
| `notify`, `unnotify` | `key`, `title`, `body`, `urgent`, `actions` | A notification (Windows; on Linux the core talks to the desktop itself) |
| `quit` | | End the program |

`token` is an activation token of the desktop, so that a window may come to the front.

## Calls: to the core

| Name | With | |
| --- | --- | --- |
| `view` | `name`, `on` | A view is seen or not. It looks for devices while there is one, and a few seconds longer |
| `focus` | `on` | A window of ours has the focus: then no notification is needed |
| `power` | `on` | |
| `mode` | `mode`, `seconds` | `off`, `contacts`, `everyone`; for some seconds, or 0 |
| `rename`, `contacts` | `name` / `list` | This computer's name; own addresses for the wake signal |
| `answer` | `id`, `yes`, `trust` | To a request |
| `untrust` | `id` | |
| `pick`, `unpick` | `files`, `add` / `text`, `title` | What waits to be sent; `add` joins it to what waits already |
| `send` | `id`, `files`? | To a device: these files, else what waits, else it asks for some |
| `choose` | `id`? / `folder` | Ask for files, for this device or for one that is chosen afterwards; or for the folder with the Apple account's files |
| `chosen` | `files` | What the interface's own dialog brought, nothing if it was closed |
| `retry`, `cancel`, `open`, `folder`, `copy` | `id` | Of a transfer. `retry` looks for the device for up to 25 seconds; one that only has the same name gets it after 10 at the earliest |
| `clear` | | Forget the finished transfers |
| `copy_text` | `text` | |
| `notice` | `key`, `action` | A button of a toast or a notification |
| `tray` | `id` | An entry of the icon's menu |
| `args` | `argv`, `cwd`, `token` | A command line, also that of a second start. `--failed ID FILES…` is from the widget: the files of a transfer that failed, for "Try Again". A program that does not know the transfer ignores it, and none is started for it. Both have the files then: whoever sees the same ones go to the same device again, not sent from here, keeps them for that transfer and no longer offers the old one |
| `allow` | | The service said no to this session (`main` has the `page` `refused`): ask again, and the desktop may ask for a password |
| `helper` | a message, see below | For the shared clipboard and the second display |
| `display_send` | | Send the link of the second display: it waits like a text |

What a switch shows is what the user chose, at once; if the service refuses, it goes back and a toast says why.

## Messages of the session helper

A JSON object in a line, in both directions. It ends when its input is closed.

To it, by `do`: `hint` (a device nearby copied something), `copy` (`text` or `paths`), `clip` (`on`), `pair_open`, `pair_close`,
`pair_answer` (`yes`), `unpair` (`id`), `import` (`url`), `forget`, `allow` (`id`, `yes`), `display` (`on`).

From it, by `t`: `clip` (`on`, `status`, `connected`, `error`, `apple`, `paired`), `copied` (`who`, `what`), `notice` (`text`),
`pair` (`name`, `digits`), `pair_end` (`name`, `why`), `imported` (`what`, `why`), `allow` (`id`, `name`: an Apple device that
says it is the user's and cannot prove it; asked once, and the settings show it until there is an answer), `display` (`state`: `off`, `starting`, `on`; `url`,
`backend`, `error`).

## Where the popup and the icon go

| Desktop | Icon | Popup |
| --- | --- | --- |
| Plasma | the widget `org.aurora.awdl` in the system tray; if it is there, the program shows no second icon | the widget's own |
| Hyprland, Sway and others with layer-shell | StatusNotifierItem, so Waybar and the like show it | a layer at the corner of the click (needs `layer-shell-qt`) |
| GNOME | the same, with the AppIndicator extension | none: a click opens the window |
| X11 | the same | a window without a frame where the click was |
| Windows 11 | notification area | above the clock |

Files are chosen in the desktop's own dialog, which comes through `org.freedesktop.portal.FileChooser`
(`ui/core/src/portal.rs`). Qt has the same dialogs only for programs with QtWidgets, and else shows a plain one of its
own, which is the last resort here.

## Windows

`AWDL.exe` is built on Linux with llvm-mingw (a build with MSVC should work and was not tried):

```bash
cmake -S ui -B win -G Ninja -DCMAKE_TOOLCHAIN_FILE=... -DQT_HOST_PATH=/usr -DAWDL_RUST_TARGET=aarch64-pc-windows-gnullvm
ninja -C win
python3 ui/windows/bundle.py win QT_FOR_WINDOWS AWDL-win-arm64 --tools LLVM_MINGW/bin --dlls LLVM_MINGW/aarch64-w64-mingw32/bin
```

The folder has everything it needs. `install.cmd` in it installs or updates AWDL for the user who runs it
(`install.ps1`, no administrator): `%LOCALAPPDATA%\Programs\AWDL`, the Start menu, the start with Windows. Settings >
Apps removes it. There is no service for Windows yet, so the program says that it is not running.

`try.ps1` alone installs nothing: it runs the program with invented devices for about two minutes and writes pictures of
its windows and numbers to `out\`. It ends with the number of things that failed. `try.ps1 -Install` tries the installer
too (install, update, remove, install) and leaves AWDL installed.

It is drawn without Direct3D there (`QT_QUICK_BACKEND=software`, set in `main.cpp`): the same look, on the screen after
0.13 s instead of 0.83 s, with 39 MB instead of 100 MB (MacBook Air M5). `QSG_RHI_BACKEND=d3d11` is the other way.
After a change to `org.aurora.Awdl.svg`, `ui/windows/icon.py` makes the `.ico` for `AWDL.exe`.

Windows 11 puts the icon of a new program behind the arrow beside the clock; the user drags it out once.
A popup that opened by itself for a request does not have the focus. Windows then paints a plain grey instead of
the blurred desktop behind it, so the popup lays a veil of its own colour over that (`Theme.veil`).
