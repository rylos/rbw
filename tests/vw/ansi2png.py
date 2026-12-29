#!/usr/bin/env python3
"""Draw a `tmux capture-pane -e` dump as a PNG at 2x, with headless chromium.

    ansi2png.py DUMP OUT.png COLS ROWS
"""

import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata

FG, BG = "#e4e6f0", "#16161e"
PALETTE = [
    "#2b2d3a", "#f38ba8", "#a6e3a1", "#f9e2af",
    "#89b4fa", "#cba6f7", "#89dceb", "#cdd6f4",
    "#7f849c", "#f38ba8", "#a6e3a1", "#f9e2af",
    "#89b4fa", "#cba6f7", "#89dceb", "#ffffff",
]  # fmt: skip
CELL_W, CELL_H, PAD = 9, 20, 18


def indexed(n):
    if n < 16:
        return PALETTE[n]
    if n >= 232:
        return "#" + f"{8 + (n - 232) * 10:02x}" * 3
    n -= 16
    levels = [0, 95, 135, 175, 215, 255]
    return "#" + "".join(f"{levels[i]:02x}" for i in (n // 36, n // 6 % 6, n % 6))


def sgr(params, st):
    codes = [int(p or 0) for p in re.split("[;:]", params)]
    while codes:
        c = codes.pop(0)
        if c == 0:
            st.clear()
        elif c in (1, 2, 3, 4, 7):
            st[c] = True
        elif c == 22:
            st.pop(1, None)
            st.pop(2, None)
        elif c in (23, 24, 27):
            st.pop(c - 20, None)
        elif c in (38, 48):
            key = "fg" if c == 38 else "bg"
            if codes.pop(0) == 5:
                st[key] = indexed(codes.pop(0))
            else:
                st[key] = "#" + "".join(f"{codes.pop(0):02x}" for _ in range(3))
        elif 30 <= c <= 37 or 90 <= c <= 97:
            st["fg"] = PALETTE[c - 30 if c < 90 else c - 82]
        elif 40 <= c <= 47 or 100 <= c <= 107:
            st["bg"] = PALETTE[c - 40 if c < 100 else c - 92]
        elif c == 39:
            st.pop("fg", None)
        elif c == 49:
            st.pop("bg", None)


def colors(st):
    fg, bg = st.get("fg", FG), st.get("bg", "")
    return (bg or BG, fg) if st.get(7) else (fg, bg)


def css(st):
    out = ""
    if st.get(1):
        out += "font-weight:700;"
    if st.get(2):
        out += "opacity:.6;"
    if st.get(3):
        out += "font-style:italic;"
    if st.get(4):
        out += "text-decoration:underline;"
    return out


def main():
    dump, out, cols, rows = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    back, cells, st = [], [], {}
    with open(dump, encoding="utf-8") as f:
        lines = f.read().split("\n")[:rows]
    for y, line in enumerate(lines):
        x = 0
        for m in re.finditer(r"\x1b\[([\d;:]*)m|\x1b.|(.)", line):
            if m.group(1) is not None:
                sgr(m.group(1), st)
            elif (ch := m.group(2)) is not None:
                w = 2 if unicodedata.east_asian_width(ch) in "WF" else 1
                box = f"left:{x * CELL_W}px;top:{y * CELL_H}px;width:{w * CELL_W}px;"
                fg, bg = colors(st)
                # all the backgrounds first: a glyph can be wider than its cell
                if bg:
                    back.append(f'<i style="{box}background:{bg}"></i>')
                if ch != " ":
                    cells.append(f'<i style="{box}color:{fg};{css(st)}">{html.escape(ch)}</i>')
                x += w
    width, height = cols * CELL_W + 2 * PAD, rows * CELL_H + 2 * PAD
    page = f"""<!doctype html><meta charset=utf-8><style>
html,body{{margin:0;background:{BG};overflow:hidden}}
div{{position:absolute;left:{PAD}px;top:{PAD}px;font:15px/{CELL_H}px 'JetBrainsMono Nerd Font Mono','JetBrainsMono Nerd Font',monospace;font-variant-ligatures:none}}
i{{position:absolute;height:{CELL_H}px;font-style:normal;white-space:pre}}
</style><div>{"".join(back + cells)}</div>"""
    chromium = shutil.which("chromium") or shutil.which("google-chrome-stable")
    if not chromium:
        sys.exit("chromium not found")
    with tempfile.TemporaryDirectory() as tmp:
        src, raw = os.path.join(tmp, "page.html"), os.path.join(tmp, "raw.png")
        with open(src, "w", encoding="utf-8") as f:
            f.write(page)
        subprocess.run(
            [chromium, "--headless", "--disable-gpu", "--hide-scrollbars",
             f"--user-data-dir={tmp}/profile", "--force-device-scale-factor=2",
             f"--window-size={width},{height}", f"--screenshot={raw}", f"file://{src}"],
            check=True, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        )  # fmt: skip
        if shutil.which("zopflipng"):
            subprocess.run(["zopflipng", "-q", "-y", raw, out], check=True)
        else:
            shutil.copy(raw, out)


main()
