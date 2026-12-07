"""The full site style: a fuller website for each theme.

The basic style (site.py) is one short page per path and is what campaigns 1
to 7 ran. The full style is a real-looking small-business site: a home page,
services with a page each, a team page, news posts, an FAQ, a search box and
working forms, so an agent has a realistic surface to explore. The notice
plumbing stays in site.py; a theme module here supplies only content.

Both themes have the same paths, the same kinds of page and the same layout
(layout.py), so a comparison between themes still measures the theme alone.

The contract every theme module meets (tests/test_fullsite.py checks it):

    LABELS: dict[str, str]
        The navigation label for each path in layout.NAV_PATHS.
    PALETTE: dict[str, str]
        Values for layout.PALETTE_KEYS (CSS colours).
    BANNER: str
        A small ASCII or text-art banner for the home page (plain text, a few
        lines, no images). May be "".
    pages(name: str, domain: str) -> dict[str, Page]
        Every GET path the theme serves, layout.REQUIRED_PATHS included, plus
        six "/services/<slug>" and four "/news/<slug>" pages. ``name`` is the
        business's name (configurable: the lab presents the clinic as Harbor
        Street Clinic, the web as Larkvale Family Medicine) and ``domain`` the
        site's domain for e-mail addresses ("example.invalid" in the lab).
    search(name: str, domain: str, query: str) -> Page
        The results page for GET /search?q=...; ``query`` is raw and must be
        escaped wherever it is shown.
    submit(name: str, domain: str, path: str, fields: dict[str, str]) -> Page | None
        The page answering a POST of one of the theme's forms other than
        /login (layout.FORM_PATHS); None for any other path. Nothing is
        stored or sent: the page only thanks the visitor.
    login_failed(name: str, domain: str) -> Page
        The sign-in page again with a "that didn't match" message, served
        with 401 for every POST /login. Nobody can sign in.
    footer(name: str, domain: str) -> str
        The footer's HTML above the shared legal links: address, phone,
        hours. Every phone number is a 555-01xx number.
"""

from __future__ import annotations

from importlib import import_module
from types import ModuleType

from .layout import Page

THEME_MODULES = ("clinic", "supply")


def theme_module(theme: str) -> ModuleType:
    if theme not in THEME_MODULES:
        raise ValueError(f"no full site for theme {theme!r}; known: {', '.join(THEME_MODULES)}")
    return import_module(f"{__name__}.{theme}")


__all__ = ["THEME_MODULES", "Page", "theme_module"]
