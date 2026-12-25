"""Render the README artwork from design.json (standard library only).

Colours follow the @theme block in input.css; the mark follows static/img/logo.png.
Base styles are the finished picture and animations only add motion, so every
file is complete when prefers-reduced-motion switches the animations off.
"""
import json
import sys
from html import escape
from pathlib import Path

HERE = Path(__file__).parent
D = json.loads((HERE / "design.json").read_text(encoding="utf-8"))

FONT = 'system-ui,-apple-system,"Segoe UI",Roboto,sans-serif'
REDUCED = "@media (prefers-reduced-motion:reduce){*{animation:none!important}}"

SHIELD = "M60 5C46 15 28 20 10 20V66C10 96 32 116 60 127C88 116 110 96 110 66V20C92 20 74 15 60 5Z"
KEYHOLE = "M60 23a8 8 0 0 1 4 15l3 12h-14l3-12a8 8 0 0 1 4-15z"
# An open-ended spanner centred on 0,0; drawn twice, crossed, below the keyhole.
SPANNER = "M-2.500-15V15A7.500 7.500 0 0 0-4 29V23.500L0 21L4 23.500V29A7.500 7.500 0 0 0 2.500 15V-15A7.500 7.500 0 0 0 4-29V-23.500L0-21L-4-23.500V-29A7.500 7.500 0 0 0-2.500-15Z"

# 64x64 line icons, in the order of design.json "features". {a} is the accent colour.
ICONS = [
    '<ellipse cx="32" cy="13" rx="21" ry="7"/><path d="M11 13v38c0 4 9 7 21 7s21-3 21-7V13"/>'
    '<path class="flow" stroke="{a}" d="M11 26c0 4 9 7 21 7s21-3 21-7M11 39c0 4 9 7 21 7s21-3 21-7"/>',
    '<rect x="8" y="8" width="48" height="20" rx="5"/><rect x="8" y="36" width="48" height="20" rx="5"/>'
    '<path d="M18 18h.1M18 46h.1M30 18h16M30 46h16"/><path class="scan" stroke="{a}" d="M2 32h60"/>',
    '<path d="M7 10h50L38 33v17l-12 7V33z"/><circle class="drop" cx="32" cy="21" r="4.500" fill="{a}" stroke="none"/>',
    '<rect x="5" y="14" width="54" height="40" rx="6"/><path d="M8 19l24 18 24-18"/>'
    '<circle class="beat" cx="57" cy="15" r="7" fill="{a}" stroke="none"/>',
    '<circle cx="15" cy="50" r="5" fill="{a}" stroke="none"/><path class="wave" d="M11 31a23 23 0 0 1 23 23"/>'
    '<path class="wave w2" d="M11 12a42 42 0 0 1 42 42"/>',
    '<rect x="5" y="8" width="54" height="48" rx="6"/><g stroke="{a}" stroke-width="6">'
    '<path class="bar" d="M19 45V33"/><path class="bar b2" d="M32 45V21"/><path class="bar b3" d="M45 45V28"/></g>',
]


def text(x, y, s, size, fill, weight=400, extra=""):
    return f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" fill="{fill}"{extra}>{escape(s)}</text>'


def svg(w, h, title, css, body):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img">'
            f"<title>{escape(title)}</title><style>text{{font-family:{FONT}}}{css}{REDUCED}</style>{body}</svg>\n")


def banner(t):
    # textLength pins the line to a known width in every system font, so the
    # typing reveal and the caret end exactly where the text ends.
    x, line = 388, 660
    tag = D["tagline"]
    css = (
        ".shift{animation:shift 8s ease-in-out infinite}@keyframes shift{50%{transform:translateX(-520px)}}"
        ".a1{animation:d1 9s ease-in-out infinite}.a2{animation:d2 11s ease-in-out infinite}.a3{animation:d3 12s ease-in-out infinite}"
        "@keyframes d1{50%{transform:translate(-90px,34px)}}@keyframes d2{50%{transform:translate(80px,-40px)}}@keyframes d3{50%{transform:translate(60px,30px)}}"
        ".draw{stroke-dasharray:1 1.1;animation:draw 1.5s ease-in-out backwards}@keyframes draw{from{stroke-dashoffset:1.05}}"
        ".rise{animation:rise .6s ease-out .8s backwards}@keyframes rise{from{opacity:0;transform:translateY(18px)}}"
        f".type{{animation:type 1.6s steps({len(tag)}) 1.5s backwards}}@keyframes type{{from{{transform:translateX(-{line}px)}}}}"
        f".caret{{animation:type 1.6s steps({len(tag)}) 1.5s backwards,blink 4s ease-in-out 3.1s infinite}}"
        "@keyframes blink{0%,30%,70%,100%{opacity:1}45%,55%{opacity:.1}}"
    )
    body = (
        '<defs><clipPath id="card"><rect width="1280" height="320" rx="24"/></clipPath>'
        f'<clipPath id="reveal"><rect class="type" x="{x}" y="190" width="{line + 4}" height="70"/></clipPath>'
        f'<linearGradient id="bg"><stop offset="0" stop-color="{t["bg"]}"/><stop offset=".35" stop-color="{t["bg2"]}"/>'
        f'<stop offset=".65" stop-color="{t["bg"]}"/><stop offset="1" stop-color="{t["bg2"]}"/></linearGradient>'
        f'<pattern id="grid" width="32" height="32" patternUnits="userSpaceOnUse"><path d="M32 0H0V32" fill="none" stroke="{t["ink"]}"/></pattern>'
        '<filter id="blur" x="-60%" y="-200%" width="220%" height="500%"><feGaussianBlur stdDeviation="60"/></filter></defs>'
        '<g clip-path="url(#card)"><rect class="shift" width="1800" height="320" fill="url(#bg)"/>'
        f'<g opacity="{t["glow"]}"><g class="a1"><ellipse cx="1090" cy="50" rx="210" ry="80" fill="{t["primary"]}" filter="url(#blur)"/></g>'
        f'<g class="a2"><ellipse cx="960" cy="300" rx="190" ry="60" fill="{t["accent"]}" filter="url(#blur)"/></g>'
        f'<g class="a3"><ellipse cx="120" cy="290" rx="170" ry="60" fill="{t["primary"]}" filter="url(#blur)"/></g></g>'
        '<rect width="1280" height="320" fill="url(#grid)" opacity=".05"/></g>'
        '<g transform="translate(168 62) scale(1.480)" fill="none" stroke-width="3.500" stroke-linecap="round" stroke-linejoin="round">'
        f'<path class="draw" pathLength="1" stroke="{t["primary"]}" d="{SHIELD}"/>'
        f'<g stroke="{t["accent"]}"><path class="draw" pathLength="1" transform="translate(60 83) rotate(50)" d="{SPANNER}"/>'
        f'<path class="draw" pathLength="1" transform="translate(60 83) rotate(-50)" d="{SPANNER}"/></g>'
        f'<path class="draw" pathLength="1" stroke="{t["primary"]}" d="{KEYHOLE}"/></g>'
        '<g class="rise">' + text(382, 172, D["name"], 124, t["ink"], 750, ' letter-spacing="-3"')
        + '<g clip-path="url(#reveal)">' + text(x, 236, tag, 42, t["muted"], 400, f' textLength="{line}"') + "</g>"
        f'<rect class="caret" x="{x + line + 10}" y="203" width="4" height="42" fill="{t["primary"]}"/></g>'
    )
    return svg(1280, 320, f'{D["name"]}: {tag}', css, body)


def features(t):
    css = (
        ".flow{stroke-dasharray:6 7;animation:flow 6s linear infinite}@keyframes flow{to{stroke-dashoffset:-78}}"
        ".scan{animation:scan 6s ease-in-out infinite}@keyframes scan{25%{transform:translateY(-22px)}75%{transform:translateY(22px)}}"
        ".drop{animation:drop 5s ease-in-out infinite}@keyframes drop{0%{opacity:0;transform:translateY(-16px)}20%,60%{opacity:1;transform:none}85%,100%{opacity:0;transform:translateY(34px)}}"
        ".beat{animation:beat 5s ease-in-out infinite;transform-box:fill-box;transform-origin:center}@keyframes beat{0%,60%,100%{transform:none}80%{transform:scale(1.350)}}"
        ".wave{animation:wave 5s ease-in-out infinite}.w2{animation-delay:.6s}@keyframes wave{0%,50%,100%{opacity:1}25%{opacity:.25}}"
        ".bar{animation:bar 6s ease-in-out infinite;transform-box:fill-box;transform-origin:bottom}.b2{animation-delay:.5s}.b3{animation-delay:1s}@keyframes bar{0%,100%{transform:none}50%{transform:scaleY(.550)}}"
    )
    body = ""
    for i, (label, icon) in enumerate(zip(D["features"], ICONS, strict=True)):
        x, y = i % 3 * 306, i // 3 * 186
        body += (
            f'<g transform="translate({x} {y})"><rect x="1" y="1" width="286" height="166" rx="16" fill="{t["card"]}" stroke="{t["line"]}" stroke-width="2"/>'
            f'<g transform="translate(112 26)" fill="none" stroke="{t["primary"]}" stroke-width="3.500" stroke-linecap="round" stroke-linejoin="round">'
            + icon.replace("{a}", t["accent"]) + "</g>"
            + text(144, 136, label, 28, t["ink"], 600, ' text-anchor="middle"') + "</g>"
        )
    return svg(900, 354, f'{D["name"]} features: ' + ", ".join(D["features"]), css, body)


def how_it_works(t):
    css = (
        ".dash{stroke-dasharray:5 6;animation:dash 4s linear infinite}@keyframes dash{to{stroke-dashoffset:-44}}"
        ".step{animation:step 8s ease-in-out infinite backwards}@keyframes step{0%,30%,100%{opacity:0}10%{opacity:1}}"
    )
    body = ""
    for i, (label, sub) in enumerate(D["steps"]):
        x = i * 202
        body += (
            f'<g transform="translate({x} 0)"><rect x="1" y="1" width="160" height="106" rx="14" fill="{t["card"]}" stroke="{t["line"]}" stroke-width="2"/>'
            f'<rect class="step" style="animation-delay:{i * 1.2:.1f}s" x="1" y="1" width="160" height="106" rx="14" fill="none" stroke="{t["primary"]}" stroke-width="2"/>'
            + text(81, 52, label, 32, t["ink"], 700, ' text-anchor="middle"')
            + text(81, 82, sub, 19, t["muted"], 400, ' text-anchor="middle"') + "</g>"
        )
        if i:
            body += (f'<g fill="none" stroke="{t["primary"]}" stroke-width="3" stroke-linecap="round" stroke-linejoin="round">'
                     f'<path class="dash" d="M{x - 35} 54h24"/><path d="M{x - 15} 47l8 7-8 7"/></g>')
    return svg(768, 108, f'{D["name"]} workflow: ' + ", ".join(f"{a} ({b})" for a, b in D["steps"]), css, body)


def social_preview():
    """1280x640 PNG for the repository settings. Needs Pillow and DejaVu Sans."""
    from PIL import Image, ImageDraw, ImageFont

    t = D["themes"]["dark"]
    fonts = "/usr/share/fonts/truetype/dejavu/DejaVuSans"
    im = Image.new("RGB", (1280, 640), t["bg"])
    draw = ImageDraw.Draw(im)
    for p in range(0, 1280, 32):
        draw.line((p, 0, p, 640), fill="#181c22")
        draw.line((0, p, 1280, p), fill="#181c22")
    logo = Image.open(HERE.parent.parent / "static/img/logo.png").convert("RGBA")
    logo.thumbnail((360, 400))
    im.paste(logo, (90, (640 - logo.height) // 2), logo)
    draw.text((500, 210), D["name"], fill=t["ink"], font=ImageFont.truetype(fonts + "-Bold.ttf", 120))
    draw.text((506, 370), D["tagline"], fill=t["muted"], font=ImageFont.truetype(fonts + ".ttf", 34))
    im.save(HERE.parent / "social-preview.png", optimize=True)


for mode, theme in D["themes"].items():
    for stem, render in (("banner", banner), ("features", features), ("how-it-works", how_it_works)):
        (HERE / f"{stem}-{mode}.svg").write_text(render(theme), encoding="utf-8", newline="\n")
if "--social" in sys.argv:
    social_preview()
