#!/usr/bin/env python3
"""Generate SecretLens icons — a key with cyan/red neon glow."""
from PIL import Image, ImageDraw, ImageFilter
import math, os

CYAN    = (0, 229, 255)
RED     = (233, 69, 96)
GOLD    = (253, 203, 110)
BG      = (22, 33, 62)
WHITE   = (255, 255, 255)

def draw_icon(size):
    scale = size / 48
    img = Image.new('RGBA', (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Background circle with gradient-like fill
    cx, cy = size // 2, size // 2
    r = int(22 * scale)
    for i in range(r, 0, -1):
        ratio = i / r
        c = tuple(int(BG[j] * ratio + (10, 10, 20)[j] * (1 - ratio)) for j in range(3))
        draw.ellipse([cx - i, cy - i, cx + i, cy + i], fill=(*c, 255))

    # Glow ring
    for offset in range(3, 0, -1):
        alpha = int(80 / offset)
        draw.ellipse(
            [cx - r - offset, cy - r - offset, cx + r + offset, cy + r + offset],
            outline=(*CYAN, alpha), width=1
        )

    # Key shaft (horizontal line)
    shaft_y  = int(cy + 4 * scale)
    shaft_x1 = int(cx - 2 * scale)
    shaft_x2 = int(cx + 13 * scale)
    shaft_w  = max(3, int(3 * scale))
    draw.rectangle([shaft_x1, shaft_y - shaft_w // 2, shaft_x2, shaft_y + shaft_w // 2],
                   fill=(*GOLD, 255))

    # Key teeth (2 notches on top of shaft)
    tooth_w = max(2, int(2 * scale))
    tooth_h = max(3, int(4 * scale))
    for tx in [shaft_x1 + int(4 * scale), shaft_x1 + int(9 * scale)]:
        draw.rectangle([tx, shaft_y - shaft_w // 2 - tooth_h, tx + tooth_w, shaft_y - shaft_w // 2],
                       fill=(*GOLD, 255))

    # Key ring (circle on left)
    ring_cx = int(cx - 6 * scale)
    ring_cy = shaft_y
    ring_r  = max(5, int(7 * scale))
    ring_w  = max(2, int(3 * scale))
    # Glow
    for g in range(4, 0, -1):
        draw.ellipse(
            [ring_cx - ring_r - g, ring_cy - ring_r - g,
             ring_cx + ring_r + g, ring_cy + ring_r + g],
            outline=(*RED, 40 * g), width=1
        )
    draw.ellipse(
        [ring_cx - ring_r, ring_cy - ring_r, ring_cx + ring_r, ring_cy + ring_r],
        outline=(*RED, 255), width=ring_w
    )
    # Inner highlight
    draw.ellipse(
        [ring_cx - ring_r + ring_w + 1, ring_cy - ring_r + ring_w + 1,
         ring_cx + ring_r - ring_w - 1, ring_cy + ring_r - ring_w - 1],
        outline=(*CYAN, 80), width=1
    )

    # Small dot in key ring center
    dot_r = max(1, int(2 * scale))
    draw.ellipse([ring_cx - dot_r, ring_cy - dot_r, ring_cx + dot_r, ring_cy + dot_r],
                 fill=(*CYAN, 200))

    # Outer glow blur pass
    glow = img.filter(ImageFilter.GaussianBlur(radius=max(1, int(2 * scale))))
    result = Image.alpha_composite(glow, img)
    return result

os.makedirs('icons', exist_ok=True)
for size in [16, 32, 48, 128]:
    icon = draw_icon(size)
    icon.save(f'icons/icon{size}.png')
    print(f'icons/icon{size}.png generated')

print('Done.')
