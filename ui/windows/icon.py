#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""packaging/icons/org.aurora.Awdl.ico from the .svg beside it, after a change to that. Needs rsvg-convert."""

import re
import struct
import subprocess
from pathlib import Path

SVG = Path(__file__).parents[2] / "packaging/icons/org.aurora.Awdl.svg"
# Windows wants the picture up to the edge: without the margin that other desktops have
drawing = re.sub(r'width="\d+" height="\d+" viewBox="[^"]+"', 'viewBox="7 7 114 114"', SVG.read_text(), count=1)
sizes = (16, 20, 24, 32, 40, 48, 64, 256)
pictures = [subprocess.run(["rsvg-convert", "-w", str(n), "-h", str(n)], input=drawing.encode(), capture_output=True, check=True).stdout
            for n in sizes]
head, place = struct.pack("<3H", 0, 1, len(sizes)), 6 + 16 * len(sizes)
for n, png in zip(sizes, pictures):
    head += struct.pack("<4B2H2I", n % 256, n % 256, 0, 0, 1, 32, len(png), place)
    place += len(png)
SVG.with_suffix(".ico").write_bytes(head + b"".join(pictures))
