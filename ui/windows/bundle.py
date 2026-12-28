#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""AWDL.exe with everything it needs, in one folder: for a build made on Linux.

    bundle.py BUILD_DIR QT_DIR OUT_DIR [--tools LLVM_MINGW/bin] [--dlls FOLDER] [--service FOLDER]

On Windows itself `windeployqt --qmldir ui/qml AWDL.exe` does the same.
"""

import argparse
import json
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

PLUGINS = ("platforms/qwindows", "styles/qmodernwindowsstyle", "imageformats/qsvg", "imageformats/qjpeg", "imageformats/qgif",
           "imageformats/qwebp", "iconengines/qsvgicon")
NOT_NEEDED = re.compile(r"\.(debug|lib|a|prl|pdb|qmltypes|cpp|h)$|/(designer|objects-[^/]*)/")


# Qt's own look for file dialogs and buttons: Windows has its own dialogs, and ui/qml draws the rest
UNUSED = re.compile(r"QtQuick/(Controls|NativeStyle|Dialogs/quickimpl)(/|$)")


def needs(objdump: Path, file: Path) -> list[str]:
    out = subprocess.run([objdump, "-p", file], capture_output=True, text=True, check=True).stdout
    return re.findall(r"DLL Name: (\S+)", out)


def missing(tools: Path, out: Path) -> list[str]:
    """Functions a file wants from another file of the folder that does not have them: Windows would refuse to start it."""
    offers, wants = {}, []
    for f in (p for p in out.rglob("*") if p.suffix in (".exe", ".dll")):
        text = subprocess.run([tools / "llvm-readobj", "--coff-exports", "--coff-imports", f], capture_output=True, text=True, check=True).stdout
        offers[f.name.lower()] = set(re.findall(r"Export \{\s+Ordinal: \d+\s+Name: (\S*)", text))
        for part in re.split(r"\n(?=(?:Delay)?Import \{)", text)[1:]:
            wants.append((f.name, re.search(r"Name: (\S+)", part)[1].lower(), set(re.findall(r"Symbol: (\S+)", part))))
    return [f"{user}: {name} from {lib}" for user, lib, names in wants if lib in offers for name in sorted(names - offers[lib])]


def icu_wanted(item: str) -> bool:
    """Qt has its own language data. What it asks ICU for here works with the root data."""
    folder, _, name = item.rpartition("/")
    if folder in ("rbnf", "translit", "brkitr") or name.endswith((".cnv", ".spp", ".cfu")) or name == "unames.icu":
        return False
    if folder:
        return name in ("root.res", "res_index.res", "ucadata.icu", "pool.res")
    return name == "root.res" or not re.fullmatch(r"[a-z]{2,3}(_\w+)?\.res", name)


def shrink_icu(dll: Path, tools: Path) -> None:
    """The 33 MB of ICU's data as a library with the 3 MB that are used."""
    raw = dll.read_bytes()
    pe, = struct.unpack_from("<I", raw, 0x3C)
    machine, count = struct.unpack_from("<HH", raw, pe + 4)
    table = pe + 24 + struct.unpack_from("<H", raw, pe + 20)[0]
    sections = [struct.unpack_from("<4I", raw, table + 40 * i + 8) for i in range(count)]

    def place(rva: int) -> tuple[int, int]:
        """Where that is in the file, and where its section ends."""
        size, start, stored, at = next(x for x in sections if x[1] <= rva < x[1] + max(x[0], x[2]))
        return rva - start + at, at + min(size, stored)

    exports, _ = place(struct.unpack_from("<I", raw, pe + 24 + 112)[0])
    first, _ = place(struct.unpack_from("<I", raw, exports + 28)[0])
    begin, end = place(struct.unpack_from("<I", raw, first)[0])
    symbol = dll.stem.removeprefix("lib") + "_dat"  # icudt79_dat
    with tempfile.TemporaryDirectory() as tmp:
        full, small, drop, asm, start = (Path(tmp) / n for n in (f"{symbol[:-4]}l.dat", "small.dat", "drop.txt", "data.s", "start.c"))
        full.write_bytes(raw[begin:end])
        items = subprocess.run(["icupkg", "-l", full], capture_output=True, text=True, check=True).stdout.split()
        drop.write_text("".join(f"{i}\n" for i in items if not icu_wanted(i)))
        subprocess.run(["icupkg", "-r", drop, full, small], check=True)
        asm.write_text(f'.section .rdata,"dr"\n.globl {symbol}\n.p2align 4\n{symbol}:\n.incbin "{small}"\n'
                       f'.section .drectve,"yn"\n.ascii " -export:{symbol},data"\n')
        arch = {0xAA64: "aarch64", 0x8664: "x86_64"}[machine]
        start.write_text("int DllMainCRTStartup(void *dll, unsigned why, void *more) { return 1; }\n")
        subprocess.run([tools / f"{arch}-w64-mingw32-clang", "-shared", "-nostdlib", "-o", dll, asm, start], check=True)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("build", "qt", "out"):
        ap.add_argument(name, type=Path)
    ap.add_argument("--tools", type=Path, required=True, help="the bin folder of llvm-mingw")
    ap.add_argument("--service", type=Path, help="the folder with aurora-awdld.exe and aurora-awdl.exe, built from service/")
    ap.add_argument("--scanner", default="/usr/lib/qt6/qmlimportscanner")
    ap.add_argument("--dlls", type=Path, action="append", default=[], help="more folders with DLLs")
    a = ap.parse_args()
    if a.out.exists() and not (a.out / "AWDL.exe").exists() and any(a.out.iterdir()):
        ap.error(f"{a.out} is not empty and not one of these folders")
    shutil.rmtree(a.out, ignore_errors=True)
    a.out.mkdir(parents=True)
    shutil.copy2(a.build / "AWDL.exe", a.out)
    if a.service:
        for name in ("aurora-awdld.exe", "aurora-awdl.exe"):
            shutil.copy2(a.service / name, a.out)

    qt = next(p for p in (a.qt / "share" / "qt6", a.qt / "lib" / "qt6", a.qt) if (p / "plugins").is_dir())
    for plugin in PLUGINS:
        src = qt / "plugins" / f"{plugin}.dll"
        if src.exists():
            (a.out / "plugins" / plugin).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, a.out / "plugins" / Path(plugin).parent)
    scan = subprocess.run([a.scanner, "-rootPath", Path(__file__).parent.parent / "qml", "-importPath", qt / "qml"],
                          capture_output=True, text=True, check=True).stdout
    for mod in json.loads(scan):
        src = Path(mod.get("path", ""))
        if mod["type"] != "module" or not mod.get("path") or not src.is_relative_to(qt / "qml"):
            continue
        if UNUSED.search(str(src.relative_to(qt / "qml"))):
            continue
        where = a.out / "qml" / src.relative_to(qt / "qml")
        for f in src.rglob("*"):
            inner = f.relative_to(src)
            # A folder with a qmldir of its own is another module: it is in the list if it is needed
            own = any((src / p / "qmldir").exists() for p in list(inner.parents)[:-1])
            if f.is_file() and not own and not NOT_NEEDED.search("/" + str(inner)):
                (where / inner).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(f, where / inner)
    (a.out / "qt.conf").write_text("[Paths]\nPrefix = .\nPlugins = plugins\nQmlImports = qml\n")

    folders = [a.qt / "bin", *a.dlls]
    todo, system = [p for p in a.out.rglob("*") if p.suffix in (".exe", ".dll")], set()
    while todo:
        for name in needs(a.tools / "llvm-objdump", todo.pop()):
            if (a.out / name).exists():
                continue
            src = next((d / name for d in folders if (d / name).exists()), None)
            if src is None:
                system.add(name)
            else:
                todo.append(Path(shutil.copy2(src, a.out)))
    for f in [p for p in a.out.rglob("*") if p.suffix in (".exe", ".dll")]:
        subprocess.run([a.tools / "llvm-strip", "--strip-all", f], check=True)
    if shutil.which("icupkg"):
        for f in a.out.glob("libicudt*.dll"):
            shrink_icu(f, a.tools)
    for name in ("install.cmd", "install.ps1", "service.ps1", "try.ps1", "try-install.ps1", "try-service.ps1"):
        shutil.copy2(Path(__file__).with_name(name), a.out)
    if lost := sorted(n for n in system if n.lower().startswith("lib")):
        raise SystemExit(f"Windows does not have {', '.join(lost)}: name the folder with --dlls")
    if lost := missing(a.tools, a.out):
        raise SystemExit("This would not start on Windows. Missing:\n  " + "\n  ".join(lost))
    size = sum(f.stat().st_size for f in a.out.rglob("*") if f.is_file())
    print(f"{a.out}: {size / 1e6:.0f} MB. Expected from Windows: {', '.join(sorted(system, key=str.lower))}")


if __name__ == "__main__":
    main()
