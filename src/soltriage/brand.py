"""Rahimsec branding for the UI and reports: logo and fonts are embedded, so nothing is loaded from the internet.

Fonts (Poppins, Space Grotesk, Fira Code) are licensed under the SIL Open Font License.
"""
import base64
import os
from functools import lru_cache

_DIR = os.path.join(os.path.dirname(__file__), "brand")
_FONTS = [("Poppins", 600, "poppins-latin-600-normal"), ("Poppins", 700, "poppins-latin-700-normal"),
          ("Space Grotesk", 400, "space-grotesk-latin-400-normal"), ("Space Grotesk", 600, "space-grotesk-latin-600-normal"),
          ("Fira Code", 400, "fira-code-latin-400-normal")]

BRAND_CSS_VARS = (":root{--bg:#000;--card:#0d0d0d;--card2:#141414;--line:#2c2c2c;--ink:#fff;--ink2:#e0e0e0;--mut:#9a9a9a;"
                  "--neon:#afff00;--red:#ff4d4d;--org:#ff9f1a;--yel:#ffd23f;--grn:#7ee787;--blu:#6fb1ff;--gry:#8b8b8b;"
                  "--logo:#afff00;--f-head:'Poppins',system-ui,sans-serif;--f-body:'Space Grotesk',system-ui,'Segoe UI',sans-serif;"
                  "--f-mono:'Fira Code',ui-monospace,Consolas,monospace}")

REPO_URL = "https://github.com/onlyrahimsec/soltriage"


def _b64(name):
    try:
        with open(os.path.join(_DIR, name), "rb") as f:
            return base64.b64encode(f.read()).decode()
    except OSError:
        return ""


@lru_cache(maxsize=1)
def font_css():
    out = []
    for fam, weight, fn in _FONTS:
        data = _b64(fn + ".woff2")
        if data:
            out.append(f"@font-face{{font-family:'{fam}';font-weight:{weight};font-style:normal;font-display:swap;"
                       f"src:url(data:font/woff2;base64,{data}) format('woff2')}}")
    return "".join(out)


@lru_cache(maxsize=1)
def logo_uri():
    data = _b64("logo_mark.png")
    return f"data:image/png;base64,{data}" if data else ""


def logo_img(height=34):
    uri = logo_uri()
    return f"<img class='logo' src='{uri}' alt='Rahimsec' height='{height}'>" if uri else ""


FOOTER_HTML = ("Built by <b>Rahim</b> (Rahimsec) &middot; github.com/onlyrahimsec/soltriage &middot; "
               "SolTriage only suggests. Confirm every finding by hand. Scan only code you are allowed to test.")
