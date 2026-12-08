"""Render a short terminal demo GIF for the README.

Requires Pillow and DejaVu Sans Mono. Run from the repository root:

    python tools/make_demo_gif.py

The output is docs/media/demo.gif. The animation is deterministic: the same script produces the
same frames.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

WIDTH, HEIGHT = 920, 520
FPS = 12
DURATION = 9.0
BG = (13, 17, 23)
BAR = (22, 27, 34)
BORDER = (48, 54, 61)
FG = (201, 209, 217)
DIM = (110, 118, 129)
GREEN = (63, 185, 80)
CYAN = (88, 166, 255)
YELLOW = (210, 153, 34)
RED = (248, 81, 73)
AMBER = (227, 179, 65)

MONO = "/usr/share/fonts/TTF/DejaVuSansMono.ttf"
MONO_BOLD = "/usr/share/fonts/TTF/DejaVuSansMono-Bold.ttf"
FONT = ImageFont.truetype(MONO, 19)
SMALL = ImageFont.truetype(MONO, 14)
TITLE = ImageFont.truetype(MONO_BOLD, 14)

CONTENT_X = 44
CONTENT_Y = 90
LINE_H = 27

# (start, end or None, kind, text, colour); typed events reveal text between start and end.
EVENTS: list[tuple[float, float, str, str, tuple[int, int, int]]] = [
    (0.5, 2.0, "typed", "sbom-lite scan ./legacy-app --out bom.json", FG),
    (2.05, 0.0, "text", "  scan complete", GREEN),
    (2.25, 0.0, "text", "  dpkg         3 packages", FG),
    (2.45, 0.0, "text", "  npm          2 packages", FG),
    (2.65, 0.0, "text", "  heuristics   1 inferred", YELLOW),
    (2.90, 0.0, "text", "  wrote bom.json  ·  6 components  ·  1 needs review", FG),
    (3.05, 0.0, "text", "", FG),
    (3.35, 4.85, "typed", "sbom-lite review bom.json", FG),
    (4.95, 0.0, "text", "  1 component needs a human", CYAN),
    (5.20, 0.0, "text", "  libvendor-2.3.4 (2.3.4)", FG),
    (5.45, 0.0, "text", "  identified: inferred, confidence 0.40", YELLOW),
    (5.70, 0.0, "text", "  why: printable string in a binary", DIM),
    (5.95, 0.0, "text", "  verify: check the app's own version output", DIM),
    (6.20, 0.0, "text", "  read-only · offline · deterministic", DIM),
]


def typed_text(start: float, end: float, text: str, t: float) -> str:
    if t < start:
        return ""
    if t >= end:
        return text
    proportion = (t - start) / (end - start)
    return text[: max(1, int(len(text) * proportion))]


def frame(t: float) -> Image.Image:
    image = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((10, 10, WIDTH - 10, HEIGHT - 10), radius=12, outline=BORDER, width=1)
    draw.rounded_rectangle((10, 10, WIDTH - 10, 62), radius=12, fill=BAR)
    draw.rectangle((10, 52, WIDTH - 10, 62), fill=BAR)
    for x, colour in ((34, RED), (56, AMBER), (78, GREEN)):
        draw.ellipse((x - 6, 24, x + 6, 36), fill=colour)
    draw.text((104, 23), "sbom-lite — read-only SBOM inventory", font=TITLE, fill=FG)

    y = CONTENT_Y
    for start, end, kind, text, colour in EVENTS:
        if t < start:
            break
        if kind == "typed":
            visible = typed_text(start, end, text, t)
            draw.text((CONTENT_X, y), "$", font=FONT, fill=GREEN)
            draw.text((CONTENT_X + 22, y), visible, font=FONT, fill=colour)
            if t < end and int(t * 4) % 2 == 0:
                cursor_x = CONTENT_X + 22 + draw.textlength(visible, font=FONT)
                draw.rectangle((cursor_x + 1, y + 3, cursor_x + 11, y + 23), fill=FG)
        else:
            if text:
                draw.text((CONTENT_X, y), text, font=FONT, fill=colour)
        y += LINE_H

    draw.text(
        (CONTENT_X, HEIGHT - 34),
        "github.com/nigamelastic/sbom-lite",
        font=SMALL,
        fill=DIM,
    )
    return image


def main() -> None:
    out = Path("docs/media/demo.gif")
    out.parent.mkdir(parents=True, exist_ok=True)
    count = int(FPS * DURATION)
    frames = [frame(index / FPS) for index in range(count)]
    frames[0].save(
        out,
        save_all=True,
        append_images=frames[1:],
        duration=int(1000 / FPS),
        loop=0,
        optimize=True,
        disposal=2,
    )
    print(f"wrote {out} ({out.stat().st_size / 1024:.0f} KiB, {count} frames)")


if __name__ == "__main__":
    main()
