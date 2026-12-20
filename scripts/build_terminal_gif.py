#!/usr/bin/env python3
"""Assemble the animated README terminal demo from the SVG frames.

Requires Pillow and ImageMagick's `convert`; neither is a runtime dependency of
pqaudit, which stays pure standard library. Run after make_assets.py:

    PQAUDIT_FRAME_DIR=build/frames python scripts/make_assets.py docs/assets
    python scripts/build_terminal_gif.py build/frames docs/assets

**Every frame must share one colour table.** The first build quantised each
frame independently with Image.ADAPTIVE, which gave all 28 non-initial frames
their own local palette. Pillow's optimiser crops a frame to the region that
changed, so a frame reduced to a 10x40 pixel strip carried a table derived from
that strip alone and painted it over a background drawn with a different table.
With disposal=1 the result flashed mid-playback in Chrome, and the duplicate
tables made the file 7.5 times larger than it needed to be (391 KB against 52).
"""

from __future__ import annotations

import pathlib
import subprocess
import sys

try:
    from PIL import Image
except ImportError:  # pragma: no cover - tooling script
    sys.exit("Pillow is required: pip install pillow")

PALETTE_COLOURS = 64
HOLD_MS = 4200


def dwell(index: int, lines: list[str]) -> int:
    """Milliseconds to rest after revealing line `index` (0 = empty terminal)."""
    if index == 0:
        return 700
    line = lines[index - 1]
    if not line.strip():
        return 120
    if line.startswith("$ "):
        return 1100
    if line.strip().startswith(("Detail:", "Action:")):
        return 900
    return 620


def rasterise(frame_dir: pathlib.Path, png_dir: pathlib.Path) -> list[pathlib.Path]:
    png_dir.mkdir(parents=True, exist_ok=True)
    out = []
    for svg in sorted(frame_dir.glob("f*.svg")):
        png = png_dir / f"{svg.stem}.png"
        subprocess.run(
            ["convert", "-density", "96", str(svg), str(png)],
            check=True, capture_output=True,
        )
        out.append(png)
    if not out:
        sys.exit(f"no f*.svg frames in {frame_dir}")
    return out


def build(frame_dir: pathlib.Path, asset_dir: pathlib.Path) -> None:
    pngs = rasterise(frame_dir, pathlib.Path("build/frames-png"))
    lines = (asset_dir / "terminal-demo.txt").read_text(encoding="utf-8").rstrip("\n").split("\n")
    if len(pngs) != len(lines) + 1:
        sys.exit(f"{len(pngs)} frames for {len(lines)} lines; regenerate the frames")

    frames = [Image.open(p).convert("RGB") for p in pngs]

    # The final frame contains every colour the animation ever shows, so its
    # quantisation is a master table valid for all the others.
    master = frames[-1].quantize(colors=PALETTE_COLOURS, method=Image.MEDIANCUT)
    quantised = [f.quantize(palette=master, dither=Image.Dither.NONE) for f in frames]

    durations = [dwell(i, lines) for i in range(len(quantised))]
    durations[-1] = HOLD_MS
    total = sum(durations) / 1000
    durations = [max(20, round(d / 10) * 10) for d in durations]  # GIF clock is 10ms

    gif = asset_dir / "pqaudit-terminal-demo.gif"
    quantised[0].save(
        gif, save_all=True, append_images=quantised[1:], duration=durations,
        loop=0, optimize=True, disposal=1,
    )
    frames[-1].save(asset_dir / "pqaudit-terminal-demo.png")

    verify(gif)
    print(f"wrote {gif} ({gif.stat().st_size / 1024:.1f} KB, {len(quantised)} frames, {total:.1f}s loop)")


def verify(gif: pathlib.Path) -> None:
    """Fail loudly if any frame carries its own colour table."""
    from PIL import ImageSequence

    im = Image.open(gif)
    offenders = [
        i for i, fr in enumerate(ImageSequence.Iterator(im))
        if fr.palette is not None and fr.palette.palette != im.global_palette.palette
    ]
    if offenders:
        sys.exit(f"frames {offenders} carry local colour tables; they must share the global one")


if __name__ == "__main__":
    frame_dir = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "build/frames")
    asset_dir = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "docs/assets")
    build(frame_dir, asset_dir)
