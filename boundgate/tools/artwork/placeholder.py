"""
Placeholder Boundgate artwork (until the final artwork exists): wordmark, mark and favicon of the
slate theme. The wordmark text is converted to outlines from the theme font (Source Sans Pro
Semibold), so it renders the same in an <img> everywhere.

usage (needs fonttools and pillow):
  python3 placeholder.py src/opnsense/www/themes/slate/build/fonts/SourceSansPro-Semibold/SourceSansPro-Semibold.ttf \
      src/opnsense/www/themes/slate/build/images
"""
import sys
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from PIL import Image, ImageDraw

FONT, OUT = sys.argv[1], sys.argv[2]
ACCENT = '#D4501F'
TEXT = '#ECECEC'
# mark: a boundary (rounded square) with a gateway cut into its lower edge, 48 x 48 units
MARK = ('M19 44H10a6 6 0 0 1-6-6V10a6 6 0 0 1 6-6h28a6 6 0 0 1 6 6v28a6 6 0 0 1-6 6h-9V22H19Z')
STROKE = 4

def mark_group(color):
    return (f'<path d="{MARK}" fill="none" stroke="{color}" stroke-width="{STROKE}" '
            f'stroke-linejoin="round"/>')

font = TTFont(FONT)
gs = font.getGlyphSet()
cmap = font.getBestCmap()
upm = font['head'].unitsPerEm
cap = font['OS/2'].sCapHeight or 660
size = 30.0 / cap * upm          # cap height 30 units
scale = size / upm
baseline = 38.0
x = 0.0
pen = SVGPathPen(gs)
hmtx = font['hmtx']
for ch in 'Boundgate':
    name = cmap[ord(ch)]
    tp = TransformPen(pen, (scale, 0, 0, -scale, 62 + x, baseline))
    gs[name].draw(tp)
    x += hmtx[name][0] * scale
width = 62 + x + 1
text_path = pen.getCommands()

svg_head = '<?xml version="1.0" encoding="UTF-8"?>\n'
logo = (svg_head + f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:.1f} 48" width="{width:.1f}" height="48">\n'
        '<title>Boundgate</title>\n'
        f'<g transform="translate(2 0) scale(0.917)">{mark_group(ACCENT)}</g>\n'
        f'<path fill="{TEXT}" d="{text_path}"/>\n</svg>\n')
open(f'{OUT}/default-logo.svg', 'w').write(logo)

icon = (svg_head + '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="48" height="48">\n'
        '<title>Boundgate</title>\n' + mark_group(ACCENT) + '\n</svg>\n')
open(f'{OUT}/icon-logo.svg', 'w').write(icon)

# favicon: white mark on an accent tile, drawn 8x and downsampled
S = 8
n = 50 * S
img = Image.new('RGBA', (n, n), (0, 0, 0, 0))
d = ImageDraw.Draw(img)
d.rounded_rectangle([0, 0, n - 1, n - 1], radius=10 * S, fill=ACCENT)
k = 50 * S / 48.0 * 0.72           # mark at 72 % of the tile
off = (n - 48 * k) / 2
def P(px, py):
    return (off + px * k, off + py * k)
w = int(round(STROKE * 1.35 * k))
r = 6 * k
c = 'white'
# straight segments of the outline (corners drawn as arcs)
segs = [((19, 44), (10, 44)), ((4, 38), (4, 10)), ((10, 4), (38, 4)), ((44, 10), (44, 38)),
        ((38, 44), (29, 44)), ((29, 44), (29, 22)), ((29, 22), (19, 22)), ((19, 22), (19, 44))]
for a, b in segs:
    d.line([P(*a), P(*b)], fill=c, width=w)
for cx, cy, start in ((10, 38, 90), (10, 10, 180), (38, 10, 270), (38, 38, 0)):
    x0, y0 = P(cx - 6, cy - 6)
    x1, y1 = P(cx + 6, cy + 6)
    d.arc([x0, y0, x1, y1], start, start + 90, fill=c, width=w)
for px, py in ((19, 44), (29, 44), (29, 22), (19, 22)):
    x0, y0 = P(px, py)
    d.ellipse([x0 - w / 2, y0 - w / 2, x0 + w / 2, y0 + w / 2], fill=c)
img.resize((50, 50), Image.LANCZOS).save(f'{OUT}/favicon.png', optimize=True)
print('width', round(width, 1))
