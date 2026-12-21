"""Generate embedded UI assets (fonts.css, flags.css) for the HTML webview GUI."""
import base64, glob, io, os
from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "assets", "ui")
os.makedirs(OUT, exist_ok=True)


def data_uri(path, mime):
    with open(path, "rb") as f:
        return f"data:{mime};base64," + base64.b64encode(f.read()).decode()


# ---------- fonts ----------
onest = data_uri(os.path.join(ROOT, "assets/fonts/Onest-Variable.ttf"), "font/ttf")
mono = data_uri(os.path.join(ROOT, "assets/fonts/IBMPlexMono-Regular.ttf"), "font/ttf")
mono_med = data_uri(os.path.join(ROOT, "assets/fonts/IBMPlexMono-Medium.ttf"), "font/ttf")
fonts_css = f"""
@font-face {{
  font-family: 'Onest';
  src: url('{onest}') format('truetype');
  font-weight: 100 900;
  font-style: normal;
  font-display: block;
}}
@font-face {{
  font-family: 'Plex Mono';
  src: url('{mono}') format('truetype');
  font-weight: 400;
  font-style: normal;
  font-display: block;
}}
@font-face {{
  font-family: 'Plex Mono';
  src: url('{mono_med}') format('truetype');
  font-weight: 500;
  font-style: normal;
  font-display: block;
}}
"""
with open(os.path.join(OUT, "fonts.css"), "w", encoding="utf-8") as f:
    f.write(fonts_css)

# ---------- flags sprite ----------
files = sorted(glob.glob(os.path.join(ROOT, "assets", "flags", "*.png")))
COLS, CW, CH = 16, 40, 30
rows = (len(files) + COLS - 1) // COLS
sprite = Image.new("RGBA", (COLS * CW, rows * CH), (0, 0, 0, 0))
positions = {}
for idx, path in enumerate(files):
    code = os.path.splitext(os.path.basename(path))[0]
    im = Image.open(path).convert("RGBA")
    col, row = idx % COLS, idx // COLS
    x = col * CW + (CW - im.width) // 2
    y = row * CH + (CH - im.height) // 2
    sprite.paste(im, (x, y), im)
    positions[code] = (col, row)

buf = io.BytesIO()
sprite.save(buf, format="PNG", optimize=True)
sprite_b64 = base64.b64encode(buf.getvalue()).decode()

DISP_W, DISP_H = 32, 24
rules = []
for code, (col, row) in positions.items():
    rules.append(f".flag-{code}{{background-position:{-col*DISP_W}px {-row*DISP_H}px}}")

flags_css = f""".flag{{
  display:inline-block;width:{DISP_W}px;height:{DISP_H}px;flex:0 0 auto;
  background-image:url('data:image/png;base64,{sprite_b64}');
  background-size:{COLS*DISP_W}px {rows*DISP_H}px;background-repeat:no-repeat;
  border-radius:4px;box-shadow:0 0 0 1px rgba(255,255,255,.13), 0 2px 6px rgba(0,0,0,.35);
}}
""" + "\n".join(rules) + "\n"
with open(os.path.join(OUT, "flags.css"), "w", encoding="utf-8") as f:
    f.write(flags_css)

print("fonts.css", len(fonts_css), "bytes; flags.css", len(flags_css), "bytes; sprite", len(buf.getvalue()), "bytes")
