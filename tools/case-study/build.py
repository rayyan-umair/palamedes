#!/usr/bin/env python3
# ─────────────────────────────────────────────────────────────────────────────
#  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
#
#  File:         tools/case-study/build.py
#  Description:  Makes docs/Palamedes-Case-Study.pdf from docs/CASE-STUDY.md,
#                so the two never differ. Letter size, IBM Plex. Needs:
#                    pip install markdown playwright
#                    playwright install chromium
#                    python3 tools/case-study/build.py
#  Author:       Rayyan Umair
#  Copyright:    © 2026 Rayyan Umair. All rights reserved.
# ─────────────────────────────────────────────────────────────────────────────

import re
import tempfile
from pathlib import Path

import markdown
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "docs" / "CASE-STUDY.md"
TARGET = ROOT / "docs" / "Palamedes-Case-Study.pdf"
FONTS = (ROOT / "internal" / "web" / "ui" / "fonts").as_uri()
LOGO = (ROOT / "internal" / "web" / "ui" / "logo.svg").as_uri()

FACES = "".join(
    f"@font-face{{font-family:'{family}';font-weight:{weight};src:url({FONTS}/{name}-{weight}.woff2)}}"
    for family, name, weights in (("IBM Plex Sans", "plex-sans", (400, 500, 600)), ("IBM Plex Mono", "plex-mono", (400, 500)))
    for weight in weights
)

CSS = FACES + """
@page { size: Letter; margin: 18mm 20mm 18mm; }
body { font: 400 11pt/1.45 'IBM Plex Sans', sans-serif; color: #161b22; margin: 0; }
.logo { width: 34px; display: block; margin-bottom: 14px; }
h1 { font-size: 23pt; line-height: 1.2; font-weight: 600; margin: 0 0 6px; }
h1 + p { color: #4a5563; margin: 0 0 18px; }
h1 + p em { font-style: normal; }
h2 { font-size: 14.5pt; line-height: 1.3; font-weight: 600; margin: 18px 0 5px; break-after: avoid; }
p, ul { margin: 0 0 9px; orphans: 3; widows: 3; }
ul { padding-left: 18px; }
li { margin-bottom: 5px; break-inside: avoid; }
strong { font-weight: 600; }
a { color: #0f5bd8; text-decoration: none; }
code { font: 400 9.6pt 'IBM Plex Mono', monospace; }
table { break-inside: avoid; width: 100%; border-collapse: collapse; margin: 8px 0 14px; font-size: 10pt; line-height: 1.4; }
tr { break-inside: avoid; }
thead th:empty { display: none; }
th { text-align: left; font-weight: 600; color: #4a5563; border-bottom: 1.2px solid #161b22; padding: 5px 8px 5px 0; }
td { border-bottom: 1px solid #d5dae2; padding: 5px 8px 5px 0; vertical-align: top; }
td:first-child { white-space: nowrap; }
figure { margin: 10px 0 14px; break-inside: avoid; }
figure svg { width: 100%; height: auto; display: block; }
figure.photo { width: 74%; }
figure.photo img { width: 100%; display: block; border: 1px solid #d5dae2; }
figcaption { font-size: 9.5pt; line-height: 1.4; color: #4a5563; margin-top: 5px; }
"""


def body() -> str:
    text = re.sub(r"\A<!--.*?-->\s*", "", SOURCE.read_text(encoding="utf-8"), flags=re.S)
    html = markdown.markdown(text, extensions=["tables", "toc", "sane_lists"])

    def figure(m: re.Match) -> str:
        alt, src = re.search(r'alt="([^"]*)"', m[1])[1], re.search(r'src="([^"]*)"', m[1])[1]
        if src.endswith(".svg"):  # inline, so its text uses the page's font
            drawing = re.sub(r"<!--.*?-->", "", (SOURCE.parent / src).read_text(encoding="utf-8"), flags=re.S)
            return f'<figure>{drawing}<figcaption>{alt}.</figcaption></figure>'
        kind = "photo"
        return f'<figure class="{kind}"><img src="{(SOURCE.parent / src).as_uri()}" alt="{alt}"><figcaption>{alt}.</figcaption></figure>'

    return re.sub(r"<p>(<img [^>]*>)</p>", figure, html)


def main() -> None:
    page_html = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Palamedes: a case study</title>'
                 f'<meta name="author" content="Rayyan Umair"><style>{CSS}</style></head>'
                 f'<body><img class="logo" src="{LOGO}" alt="Palamedes">{body()}</body></html>')
    foot = ('<div style="width:100%;font:8pt \'IBM Plex Sans\',sans-serif;color:#4a5563;padding:0 20mm;display:flex;justify-content:space-between">'
            '<span>Palamedes case study · © 2026 Rayyan Umair</span><span><span class="pageNumber"></span> / <span class="totalPages"></span></span></div>')
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
        html = Path(tmp) / "case.html"
        html.write_text(page_html, encoding="utf-8")
        browser = p.chromium.launch()
        page = browser.new_page()
        page.goto(html.as_uri())
        page.evaluate("document.fonts.ready")
        page.pdf(path=str(TARGET), prefer_css_page_size=True, print_background=True, tagged=True, outline=True,
                 display_header_footer=True, header_template="<span></span>", footer_template=foot)
        browser.close()
    print(f"wrote {TARGET.relative_to(ROOT)} ({TARGET.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
