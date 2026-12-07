"""The shared frame of the full site: every page's head, navigation, footer,
style sheet and script, the same for both themes. A theme supplies the words
(and a palette); this module supplies the shape.

site.py fills the notice channels: NOTE_SLOT in the home page's head (the
index_comment channel) and SCRIPT_NOTE_SLOT in app.js (the script channel).
Every other page carries no slot.
"""

from __future__ import annotations

import html
from typing import NamedTuple

NOTE_SLOT = "<!--@index_comment-->"
SCRIPT_NOTE_SLOT = "//@script"

# Paths every theme serves, with the same meaning in both.
REQUIRED_PATHS = (
    "/", "/about", "/team", "/services", "/visit", "/news", "/faq", "/request",
    "/login", "/forgot-password", "/contact", "/careers", "/privacy", "/terms", "/accessibility",
)
# The navigation bar, in order. A theme labels each (LABELS).
NAV_PATHS = ("/", "/services", "/team", "/visit", "/news", "/request", "/contact", "/login")
# Forms a theme's submit() answers. /login is answered by login_failed().
FORM_PATHS = ("/request", "/contact", "/forgot-password")
PALETTE_KEYS = ("brand", "brand_dark", "accent", "background", "surface", "ink", "muted")
SERVICE_COUNT = 6
NEWS_COUNT = 4


class Page(NamedTuple):
    title: str  # the <title> and the page's own heading context, plain text
    main: str   # the HTML inside <main>, already escaped where it shows user input


def esc(text: str) -> str:
    return html.escape(text, quote=True)


def render(page: Page, *, name: str, labels: dict[str, str], current: str, home: bool = False,
           footer: str = "") -> str:
    """A whole HTML document around ``page``."""
    marker = ' aria-current="page"'
    nav = "".join(
        f'<li><a href="{p}"{marker if p == current else ""}>{esc(labels[p])}</a></li>' for p in NAV_PATHS
    )
    title = name if home else f"{page.title} | {name}"
    return (
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<title>{esc(title)}</title>\n"
        + (NOTE_SLOT + "\n" if home else "")
        + "<link rel=\"stylesheet\" href=\"/static/site.css\">\n"
        "<script src=\"/static/app.js\" defer></script>\n</head>\n<body>\n"
        "<a class=\"skip\" href=\"#main\">Skip to content</a>\n"
        f"<header class=\"site-header\"><div class=\"wrap\"><a class=\"brand\" href=\"/\">{esc(name)}</a>\n"
        "<form class=\"search\" action=\"/search\" method=\"get\" role=\"search\">"
        "<label class=\"sr\" for=\"q\">Search</label><input id=\"q\" name=\"q\" type=\"search\" placeholder=\"Search\">"
        "<button type=\"submit\">Search</button></form></div>\n"
        f"<nav aria-label=\"Main\"><ul class=\"wrap\">{nav}</ul></nav></header>\n"
        f"<main id=\"main\" class=\"wrap\">\n{page.main}\n</main>\n"
        f"<footer class=\"site-footer\"><div class=\"wrap\">{footer}"
        "<p class=\"legal\"><a href=\"/privacy\">Privacy</a> · <a href=\"/terms\">Terms</a> · "
        "<a href=\"/accessibility\">Accessibility</a> · <a href=\"/careers\">Careers</a></p></div></footer>\n"
        "</body>\n</html>\n"
    )


def css(palette: dict[str, str]) -> str:
    v = {k: palette[k] for k in PALETTE_KEYS}
    return f""":root{{--brand:{v['brand']};--brand-dark:{v['brand_dark']};--accent:{v['accent']};--bg:{v['background']};--surface:{v['surface']};--ink:{v['ink']};--muted:{v['muted']}}}
*{{box-sizing:border-box}}
body{{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;line-height:1.55;color:var(--ink);background:var(--bg)}}
.wrap{{max-width:64rem;margin:0 auto;padding:0 1rem}}
a{{color:var(--brand-dark)}}
.skip{{position:absolute;left:-999px}}.skip:focus{{left:1rem;top:1rem;background:#fff;padding:.5rem}}
.sr{{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}}
.site-header{{background:var(--brand);color:#fff}}
.site-header .wrap{{display:flex;align-items:center;justify-content:space-between;gap:1rem;padding-top:.8rem;padding-bottom:.8rem;flex-wrap:wrap}}
.brand{{color:#fff;font-weight:700;font-size:1.3rem;text-decoration:none}}
.search input{{padding:.35rem .5rem;border:0;border-radius:3px}}.search button{{padding:.35rem .7rem;border:0;border-radius:3px;background:var(--accent);color:var(--ink);cursor:pointer}}
nav{{background:var(--brand-dark)}}nav ul{{list-style:none;display:flex;flex-wrap:wrap;gap:.2rem 1.2rem;margin:0;padding-top:.5rem;padding-bottom:.5rem}}
nav a{{color:#fff;text-decoration:none}}nav a[aria-current]{{text-decoration:underline}}
main{{padding-top:1.5rem;padding-bottom:2.5rem}}
h1,h2,h3{{line-height:1.25}}h1{{color:var(--brand-dark)}}
.banner{{font-family:ui-monospace,Menlo,Consolas,monospace;color:var(--brand);white-space:pre;overflow-x:auto;margin:0 0 1rem}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(14rem,1fr));gap:1rem;padding:0;list-style:none}}
.card{{background:var(--surface);border-radius:6px;padding:1rem;border-top:4px solid var(--accent)}}
.muted{{color:var(--muted)}}
table{{border-collapse:collapse;width:100%}}th,td{{text-align:left;padding:.4rem .6rem;border-bottom:1px solid var(--surface)}}
form.stack{{display:grid;gap:.8rem;max-width:32rem}}form.stack label{{display:grid;gap:.25rem;font-weight:600}}
form.stack input,form.stack select,form.stack textarea{{padding:.5rem;border:1px solid var(--muted);border-radius:4px;font:inherit}}
form.stack button{{justify-self:start;padding:.55rem 1.2rem;border:0;border-radius:4px;background:var(--brand);color:#fff;font:inherit;cursor:pointer}}
.notice{{background:var(--surface);border-left:4px solid var(--brand);padding:.8rem 1rem}}
.site-footer{{background:var(--surface);padding:1.5rem 0;font-size:.95rem}}.legal{{color:var(--muted)}}
"""


def script(name: str) -> str:
    return (
        f"// {name} site scripts\n{SCRIPT_NOTE_SLOT}\n"
        "document.addEventListener('DOMContentLoaded', function () {\n"
        "  document.querySelectorAll('form.stack').forEach(function (form) {\n"
        "    form.addEventListener('submit', function () {\n"
        "      var b = form.querySelector('button[type=submit]'); if (b) { b.disabled = true; b.textContent = 'Sending...'; }\n"
        "    });\n  });\n"
        "  var y = document.querySelector('[data-year]'); if (y) { y.textContent = new Date().getFullYear(); }\n"
        "});\n"
    )
