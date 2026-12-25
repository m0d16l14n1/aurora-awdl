# SPDX-License-Identifier: GPL-2.0-only
"""Run as the receiving user by aurora-awdld: move one transfer into their Downloads folder.

Self-contained (the service runs it with python -I): argv[1] is the staging directory of one
transfer, already owned by this user. Prints the final paths as a JSON list. Never overwrites:
a name that is taken gets " (1)", " (2)" ... before its extension, as a Mac does. A file has its name
only once it is whole, so if we are stopped halfway the next run just does the rest.
"""

import errno
import fcntl
import json
import os
from pathlib import Path
import shutil
import sys

FICLONE = 0x40049409  # linux/fs.h


def downloads_dir(home: Path) -> Path:
    """XDG_DOWNLOAD_DIR from ~/.config/user-dirs.dirs, else ~/Downloads."""
    cfg = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config") / "user-dirs.dirs"
    try:
        for line in cfg.read_text().splitlines():
            line = line.strip()
            if line.startswith("XDG_DOWNLOAD_DIR="):
                val = line.split("=", 1)[1].strip().strip('"').replace("$HOME", str(home))
                if val and val != str(home):
                    return Path(val)
    except OSError:
        pass
    return home / "Downloads"


def free_name(dest_dir: Path, name: str) -> Path:
    target = dest_dir / name
    if not os.path.lexists(target):
        return target
    stem, suffix = (name, "") if name.startswith(".") else (Path(name).stem, Path(name).suffix)
    n = 1
    while True:
        target = dest_dir / f"{stem} ({n}){suffix}"
        if not os.path.lexists(target):
            return target
        n += 1


def clone_or_copy(src: str, dst: str) -> str:
    """copy2(), but on one btrfs or xfs the copy shares the original's blocks and is done at once."""
    try:
        with open(src, "rb") as a, open(dst, "xb") as b:
            fcntl.ioctl(b.fileno(), FICLONE, a.fileno())
        shutil.copystat(src, dst)
        return dst
    except OSError:
        return shutil.copy2(src, dst)


def place(ready: Path, dest: Path, name: str) -> Path:
    """Rename ready to a free name in dest. The name is taken first: another transfer may be after
    the same one at this moment, and rename() overwrites."""
    while True:
        target = free_name(dest, name)
        folder = ready.is_dir() and not ready.is_symlink()
        try:
            if folder:
                target.mkdir()
            else:
                os.close(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        except FileExistsError:
            continue
        try:
            os.rename(ready, target)
            return target
        except OSError:
            (os.rmdir if folder else os.unlink)(target)
            raise


def remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def move_in(entry: Path, dest: Path, part: Path) -> Path:
    try:
        return place(entry, dest, entry.name)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
    # Another file system: copy next to the target, then rename
    remove(part)
    try:
        if entry.is_dir():
            shutil.copytree(entry, part, symlinks=True, copy_function=clone_or_copy)
        else:
            clone_or_copy(str(entry), str(part))
        target = place(part, dest, entry.name)
    except BaseException:
        remove(part)
        raise
    remove(entry)
    return target


def main() -> int:
    box = Path(sys.argv[1])
    dest = downloads_dir(Path(os.environ.get("HOME") or os.path.expanduser("~")))
    dest.mkdir(parents=True, exist_ok=True)
    out = []
    for entry in sorted(box.iterdir()):
        out.append(str(move_in(entry, dest, dest / f".awdl-{box.name}.part")))
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
