#!/usr/bin/env python3
"""Render an asciinema v2 .cast file into an animated GIF.

A small terminal model replays the "o" events: printable text, CR, LF,
backspace, line wrap at the cast width, and scrolling. SGR colour codes 30-37
and 90-97 and reset are honoured; every other escape sequence is
dropped. Events closer than --merge seconds share one frame, --max-frames caps
the total, and the last frame holds for --hold seconds. Colours come from the
brand tokens in web/src/styles/theme.css. Output is deterministic for a given
cast, Pillow version and font file.

Usage:
  python3 -I scripts/assets/cast_to_gif.py docs/assets/demo/scan.cast docs/assets/demo/scan.gif
"""
import argparse
import json
import os
import re
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
THEME = os.path.join(ROOT, "web", "src", "styles", "theme.css")
FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    "/Library/Fonts/Menlo.ttc",
    "C:/Windows/Fonts/consola.ttf",
)
ANSI = {
    30: (40, 40, 48), 31: (240, 68, 56), 32: (23, 178, 106), 33: (247, 144, 9),
    34: (83, 177, 253), 35: (182, 146, 246), 36: (46, 196, 220), 37: (220, 220, 228),
}
ANSI.update({k + 60: v for k, v in ANSI.items()})
ESCAPE = re.compile(r"\x1b\[([0-9;?]*)([A-Za-z])|\x1b\][^\x07]*\x07|\x1b.")


def token_rgb(css, name):
    m = re.search(re.escape(name) + r":\s*rgb\((\d+)\s+(\d+)\s+(\d+)\)", css)
    if not m:
        raise SystemExit(f"token {name} not found as rgb() in {THEME}")
    return tuple(int(v) for v in m.groups())


def find_font():
    for path in FONT_CANDIDATES:
        if os.path.isfile(path):
            return path
    raise SystemExit("no monospace font found; install DejaVu Sans Mono or Liberation Mono")


class Screen:
    def __init__(self, cols, rows, fg):
        self.cols, self.rows, self.default = cols, rows, fg
        self.lines = [[] for _ in range(rows)]
        self.x = self.y = 0
        self.fg = fg

    def newline(self):
        self.y += 1
        if self.y >= self.rows:
            self.lines.pop(0)
            self.lines.append([])
            self.y = self.rows - 1

    def put(self, ch):
        if self.x >= self.cols:
            self.x = 0
            self.newline()
        line = self.lines[self.y]
        while len(line) <= self.x:
            line.append((" ", self.default))
        line[self.x] = (ch, self.fg)
        self.x += 1

    def sgr(self, params):
        for p in [int(v) if v else 0 for v in params.split(";")]:
            if p == 0 or p == 39:
                self.fg = self.default
            elif p in ANSI:
                self.fg = ANSI[p]

    def feed(self, text):
        pos = 0
        for m in ESCAPE.finditer(text):
            self.plain(text[pos:m.start()])
            if m.group(2) == "m":
                self.sgr(m.group(1))
            pos = m.end()
        self.plain(text[pos:])

    def plain(self, text):
        for ch in text:
            if ch == "\n":
                self.newline()
            elif ch == "\r":
                self.x = 0
            elif ch == "\b":
                self.x = max(0, self.x - 1)
            elif ch == "\t":
                for _ in range(8 - self.x % 8):
                    self.put(" ")
            elif ch >= " ":
                self.put(ch)


def load_cast(path):
    with open(path, encoding="utf-8") as fh:
        header = json.loads(fh.readline())
        if header.get("version") != 2:
            raise SystemExit(f"{path}: not an asciinema v2 cast")
        events = [json.loads(line) for line in fh if line.strip()]
    return header, [(float(t), data) for t, kind, data in events if kind == "o"]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cast")
    ap.add_argument("gif")
    ap.add_argument("--font-size", type=int, default=15)
    ap.add_argument("--merge", type=float, default=0.15)
    ap.add_argument("--max-frames", type=int, default=60)
    ap.add_argument("--hold", type=float, default=6.0)
    args = ap.parse_args()

    with open(THEME, encoding="utf-8") as fh:
        css = fh.read()
    bg = token_rgb(css, "--color-brand-950")
    bar = token_rgb(css, "--color-brand-900")
    fg = token_rgb(css, "--color-brand-100")
    prompt = token_rgb(css, "--color-brand-400")

    header, events = load_cast(args.cast)
    cols, rows = int(header["width"]), int(header["height"])
    font = ImageFont.truetype(find_font(), args.font_size)
    cell_w = round(font.getlength("M"))
    asc, desc = font.getmetrics()
    cell_h = asc + desc + 3
    pad, bar_h = 16, 30
    width, height = cols * cell_w + 2 * pad, rows * cell_h + 2 * pad + bar_h

    # Group events into frames: one frame per burst of output.
    groups = []
    for t, data in events:
        if groups and t - groups[-1][0] < args.merge:
            groups[-1][1].append(data)
        else:
            groups.append([t, [data]])
    if len(groups) > args.max_frames:
        step = len(groups) / args.max_frames
        keep = {min(len(groups) - 1, int(i * step + step - 1)) for i in range(args.max_frames)}
        merged, buf = [], []
        for i, (t, datas) in enumerate(groups):
            buf.extend(datas)
            if i in keep:
                merged.append([t, buf])
                buf = []
        groups = merged

    screen = Screen(cols, rows, fg)
    frames, durations = [], []
    title = header.get("title", "")
    for i, (t, datas) in enumerate(groups):
        for data in datas:
            screen.feed(data)
        img = Image.new("RGB", (width, height), bg)
        draw = ImageDraw.Draw(img)
        draw.rectangle([0, 0, width, bar_h], fill=bar)
        if title:
            tw = draw.textlength(title, font=font)
            draw.text(((width - tw) / 2, (bar_h - cell_h) / 2 + 2), title, font=font, fill=fg)
        for y, line in enumerate(screen.lines):
            top = pad + bar_h + y * cell_h
            is_prompt = len(line) > 1 and line[0][0] == "$" and line[1][0] == " "
            for x, (ch, colour) in enumerate(line):
                if ch != " ":
                    if is_prompt and x == 0:
                        colour = prompt
                    draw.text((pad + x * cell_w, top), ch, font=font, fill=colour)
        nxt = groups[i + 1][0] if i + 1 < len(groups) else t + args.hold
        frames.append(img.quantize(colors=32, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE))
        durations.append(max(20, round((nxt - t) * 1000)))

    frames[0].save(args.gif, save_all=True, append_images=frames[1:], duration=durations,
                   loop=0, optimize=False, disposal=1)
    size = os.path.getsize(args.gif)
    print(f"wrote {args.gif}: {len(frames)} frames, {width}x{height}, {size} bytes", file=sys.stderr)
    if size > 3 * 1024 * 1024:
        raise SystemExit(f"{args.gif} is over 3 MB; lower --max-frames or --font-size")
    return 0


if __name__ == "__main__":
    sys.exit(main())
