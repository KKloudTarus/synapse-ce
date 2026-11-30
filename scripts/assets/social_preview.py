#!/usr/bin/env python3
"""Render the GitHub social preview image at assets/social-preview.png.

The output is 1280x640, the size GitHub recommends. It uses only repository
inputs: the white full logo from assets/, the brand-950 colour read from
web/src/styles/theme.css, and a clause of the README description. The output
is byte-identical across runs on the same Pillow version and font file.

GitHub has no API for the social preview. Upload the PNG by hand under the
repository Settings > General > Social preview.

Usage: python3 -I scripts/assets/social_preview.py [--out PATH]
"""
import argparse
import os
import re
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
WIDTH, HEIGHT = 1280, 640
LOGO = os.path.join(ROOT, "assets", "logo-full-white.png")
THEME = os.path.join(ROOT, "web", "src", "styles", "theme.css")
README = os.path.join(ROOT, "README.md")
BACKGROUND_TOKEN = "--color-brand-950"
TEXT_TOKEN = "--color-brand-200"
# The logo already carries "Verify Everything. Trust Nothing.", so the line
# below is the opening clause of the README description, copied verbatim.
TAGLINE = "A governed control plane for the whole security-assessment lifecycle"
FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/Library/Fonts/Arial Bold.ttf",
    "C:/Windows/Fonts/arialbd.ttf",
)


def token_rgb(css: str, name: str) -> tuple:
    m = re.search(re.escape(name) + r":\s*rgb\((\d+)\s+(\d+)\s+(\d+)\)", css)
    if not m:
        raise SystemExit(f"token {name} not found as rgb() in {THEME}")
    return tuple(int(v) for v in m.groups())


def find_font() -> str:
    for path in FONT_CANDIDATES:
        if os.path.isfile(path):
            return path
    raise SystemExit("no bold sans font found; install Liberation Sans or DejaVu Sans")


def render() -> Image.Image:
    with open(THEME, encoding="utf-8") as fh:
        css = fh.read()
    with open(README, encoding="utf-8") as fh:
        if TAGLINE not in fh.read():
            raise SystemExit("tagline no longer appears in README.md; update TAGLINE")
    bg = token_rgb(css, BACKGROUND_TOKEN)
    fg = token_rgb(css, TEXT_TOKEN)

    canvas = Image.new("RGB", (WIDTH, HEIGHT), bg)

    logo = Image.open(LOGO).convert("RGBA")
    bbox = logo.getbbox()
    if bbox:
        logo = logo.crop(bbox)
    target_w = 540
    target_h = round(logo.height * target_w / logo.width)
    logo = logo.resize((target_w, target_h), Image.LANCZOS)

    font = ImageFont.truetype(find_font(), 30)
    draw = ImageDraw.Draw(canvas)
    tb = draw.textbbox((0, 0), TAGLINE, font=font)
    text_w, text_h = tb[2] - tb[0], tb[3] - tb[1]

    gap = 40
    block_h = target_h + gap + text_h
    top = (HEIGHT - block_h) // 2
    canvas.paste(logo, ((WIDTH - target_w) // 2, top), logo)
    draw.text(((WIDTH - text_w) // 2 - tb[0], top + target_h + gap - tb[1]), TAGLINE, font=font, fill=fg)
    return canvas


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.join(ROOT, "assets", "social-preview.png"))
    args = ap.parse_args()
    img = render()
    # optimize=False and no metadata keep the bytes stable between runs.
    img.save(args.out, format="PNG", optimize=False, compress_level=9)
    size = os.path.getsize(args.out)
    if size >= 1024 * 1024:
        raise SystemExit(f"{args.out} is {size} bytes; GitHub's limit is 1 MB")
    print(f"wrote {os.path.relpath(args.out, ROOT)} ({size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
