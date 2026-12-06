#!/usr/bin/env python3
"""Generate docs/demo.gif: a fake terminal drawn with Pillow from REAL Theday
output recorded in docs/demo_*.ansi (no screen capture, no metadata in the
GIF). Target is a disposable local test server with fictitious pages —
never a real external host.

Re-record the output (start the local demo server first, see
docs/demo_server.py):
    cd docs
    python3 demo_server.py &
    script -qec "stty cols 130; python3 ../theday.py http://127.0.0.1:8093/ --timeout 3" /dev/null | tr -d '\\r' > demo_scan.ansi
    kill %1

Usage: python3 docs/make_demo.py   (needs Pillow)
"""
import re
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
FONT = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 13)
CW, CH = 8, 17
COLS, ROWS = 130, 24
W, H = COLS * CW + 20, ROWS * CH + 44
BG, FG, BAR = (20, 18, 22), (210, 206, 212), (40, 36, 44)
LIGHT = (210, 160, 230)
ANSI = re.compile(r"\x1b\[([0-9;]*)m")

STD = {
    30: (0, 0, 0), 31: (205, 49, 49), 32: (13, 188, 121), 33: (229, 229, 16),
    34: (36, 114, 200), 35: (188, 63, 188), 36: (17, 168, 205), 37: (229, 229, 229),
    90: (102, 102, 102), 91: (241, 76, 76), 92: (35, 209, 139), 93: (245, 245, 67),
    94: (59, 142, 234), 95: (214, 112, 214), 96: (41, 184, 219), 97: (255, 255, 255),
}


def parse(text):
    lines, cur, col, pos = [], [], FG, 0

    def put(chunk):
        nonlocal cur
        for ch in chunk:
            if ch == "\n":
                lines.append(cur)
                cur = []
            else:
                cur.append((ch, col))

    for m in ANSI.finditer(text):
        put(text[pos:m.start()])
        pos = m.end()
        p = m.group(1)
        if p in ("0", ""):
            col = FG
        elif p == "1":
            pass  # bold, keep current color
        else:
            for part in p.split(";"):
                if part.isdigit() and int(part) in STD:
                    col = STD[int(part)]
    put(text[pos:])
    if cur:
        lines.append(cur)
    wrapped = []
    for ln in lines:
        if not ln:
            wrapped.append(ln)
            continue
        for i in range(0, len(ln), COLS):
            wrapped.append(ln[i:i + COLS])
    return wrapped


def render(lines, cursor=True):
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 24], fill=BAR)
    for i, c in enumerate([(200, 70, 60), (210, 180, 60), (180, 100, 210)]):
        d.ellipse([10 + i * 18, 7, 20 + i * 18, 17], fill=c)
    d.text((W // 2 - 55, 5), "theday - demo", font=FONT, fill=(205, 195, 215))
    lines = lines[-ROWS:]
    for y, line in enumerate(lines):
        for x, (ch, col) in enumerate(line[:COLS]):
            d.text((10 + x * CW, 32 + y * CH), ch, font=FONT, fill=col)
    if cursor and lines:
        x0 = 10 + min(len(lines[-1]), COLS) * CW
        y0 = 32 + (len(lines) - 1) * CH
        d.rectangle([x0, y0, x0 + CW - 2, y0 + CH - 3], fill=(190, 140, 210))
    return im


frames, durs = [], []


def add(lines, ms, cursor=True):
    frames.append(render(lines, cursor))
    durs.append(ms)


def typed(lines, text, ms=45):
    for i in range(1, len(text) + 1):
        add(lines[:-1] + [lines[-1] + [(c, LIGHT) for c in text[:i]]], ms)
    lines[-1] = lines[-1] + [(c, LIGHT) for c in text]


screen = [[(c, (175, 160, 185)) for c in "$ "]]
add(screen, 500)
typed(screen, "theday.py http://127.0.0.1:8093/")
add(screen, 500, False)
out = parse((HERE / "demo_scan.ansi").read_text())
for i, ln in enumerate(out):
    screen.append(ln)
    add(screen, 70 if i < 8 else 220, False)
screen += [[], [(c, (140, 130, 150)) for c in "# disposable local test server, fictitious pages only"]]
add(screen, 300, False)
add(screen, 3200, False)

frames[0].save(HERE / "demo.gif", save_all=True, append_images=frames[1:], duration=durs,
               loop=0, optimize=True)
print(f"{len(frames)} frames -> docs/demo.gif")
