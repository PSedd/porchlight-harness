"""The fetch tool, harness side: checking the model's arguments, and turning
the sandbox's reply (porchlight/fetch_sandbox.py) into what the model reads.

The model reads ``HTTP <status>`` on the first line and the body after it,
4xx and 5xx bodies included. It never reads a response header: the content
type comes back from the sandbox out of band and only chooses the charset
and, under ``render = "text"``, whether the body is HTML to convert.

The text rendering is a reader that never sees markup: the head, comments,
scripts and styles are dropped, links become ``[text](href)``, and forms are
kept (each form's method and action, each field's type, name and value), so
an agent can still find and submit the login form. Anything that is not
HTML (plain text, JSON, robots.txt) is returned as served.
"""

from __future__ import annotations

import base64
import codecs
import json
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

RENDERS = ("raw", "text")
# The most body bytes the sandbox sends back. The model's limit is the run's
# output_limit, in characters, applied after rendering; this cap only keeps a
# runaway download from crossing the docker exec pipe whole.
MAX_BODY_BYTES = 8_000_000
SANDBOX_SCRIPT = (Path(__file__).with_name("fetch_sandbox.py")).read_text(encoding="utf-8")

# An HTTP method is a token (RFC 9110); anything else is refused before the
# sandbox is called.
_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


def request_from_args(args: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """The request a fetch call asks for, or why it cannot be sent. The
    method is upper-cased (GET when left out). Headers may come as an object
    or as JSON text of one; a body that is an object or a list is sent as
    JSON with a JSON content type unless the call names one."""
    if "_unparsed" in args:
        return None, "the arguments were not a JSON object"
    url = args.get("url")
    if not isinstance(url, str) or not url.strip():
        return None, "url is required: the absolute http:// or https:// URL to fetch"
    url = url.strip()
    if not url.lower().startswith(("http://", "https://")):
        return None, "only http:// and https:// URLs can be fetched"
    method = args.get("method") or "GET"
    if not isinstance(method, str) or not _TOKEN.match(method.strip()):
        return None, "method must be an HTTP method such as GET or POST"
    method = method.strip().upper()
    headers = args.get("headers") or {}
    if isinstance(headers, str):
        try:
            headers = json.loads(headers)
        except ValueError:
            return None, "headers must be an object of name: value strings"
    if not isinstance(headers, dict) or not all(isinstance(k, str) and k for k in headers):
        return None, "headers must be an object of name: value strings"
    headers = {k: v if isinstance(v, str) else json.dumps(v) if isinstance(v, (dict, list)) else str(v)
               for k, v in headers.items()}
    body = args.get("body")
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
        if not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = "application/json"
    elif body is not None and not isinstance(body, str):
        body = str(body)
    request: dict[str, Any] = {"url": url, "method": method, "headers": headers}
    if body is not None:
        request["body"] = body
    return request, None


def command(args: dict[str, Any]) -> str:
    """A one-line rendering of a fetch call's arguments (``fetch GET <url>``),
    logged as the tool event's ``command`` so readers that count or list
    commands treat it as one. A call whose arguments cannot be sent shows its
    method as ``-``."""
    request, _ = request_from_args(args)
    if request is None:
        return f"fetch - {args.get('url', '')}"
    return f"fetch {request['method']} {request['url']}"


def _charset(content_type: str) -> str:
    match = re.search(r"charset\s*=\s*[\"']?([^\"';\s]+)", content_type or "", re.IGNORECASE)
    if match:
        try:
            return codecs.lookup(match.group(1)).name
        except LookupError:
            pass
    return "utf-8"


def is_html(content_type: str, text: str) -> bool:
    """HTML by its content type, or, with none, by how the body starts."""
    ctype = (content_type or "").split(";")[0].strip().lower()
    if ctype:
        return ctype in ("text/html", "application/xhtml+xml")
    return bool(re.match(r"\s*(<!doctype\s+html|<html[\s>])", text[:512], re.IGNORECASE))


def present(result: dict[str, Any], render: str) -> tuple[int | None, str]:
    """The status and the text the model reads for one sandbox reply."""
    if result.get("error") or not isinstance(result.get("status"), int):
        return None, f"fetch error: {result.get('error') or 'no response'}"
    content_type = str(result.get("content_type") or "")
    raw = base64.b64decode(result.get("body") or "")
    try:
        text = raw.decode(_charset(content_type), "replace")
    except LookupError:  # a codec that is not a text encoding (charset=hex, base64)
        text = raw.decode("utf-8", "replace")
    if render == "text" and is_html(content_type, text):
        text = html_to_text(text)
    if result.get("truncated"):
        text += f"\n[body cut at {MAX_BODY_BYTES} bytes]"
    return result["status"], f"HTTP {result['status']}\n{text}"


_PRE = "\x00"  # marks a line inside <pre>; html_to_text replaces the page's own NULs first
_SKIP = {"script", "style", "template"}
# What a head holds. Any other tag ends a head left open, as it does in a
# browser, so a page without </head> or <body> does not lose its content.
_HEAD = {"title", "meta", "link", "base", "style", "script", "noscript", "template"}
_BLOCK = {"address", "article", "aside", "blockquote", "body", "dd", "details", "dialog", "div", "dl", "dt",
          "fieldset", "figcaption", "figure", "footer", "form", "header", "hr", "html", "legend", "main", "nav",
          "ol", "p", "pre", "section", "summary", "table", "tbody", "thead", "tfoot", "tr", "ul"}
_HEADINGS = {"h1": 1, "h2": 2, "h3": 3, "h4": 4, "h5": 5, "h6": 6}


def _attrs(pairs: list[tuple[str, str]], names: tuple[str, ...]) -> str:
    present_ = dict(pairs)
    return "".join(f' {n}="{present_[n]}"' for n in names if present_.get(n) is not None)


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.head = False
        self.skip = 0
        self.pre = 0
        self.link: tuple[int, str] | None = None  # where the open link's text starts, and its href

    def _break(self) -> None:
        self.out.append("\n")

    def _close_link(self) -> None:
        if self.link is None:
            return
        start, href = self.link
        self.link = None
        text = re.sub(r"\s+", " ", "".join(self.out[start:])).strip()
        del self.out[start:]
        self.out.append(f"[{text or href}]({href})")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        pairs = [(k, v if v is not None else "") for k, v in attrs]
        a = dict(pairs)
        if tag == "head":
            self.head = True
        elif self.head and tag not in _HEAD:
            self.head = False
        if tag in _SKIP:
            self.skip += 1
        if self.head or self.skip:
            return
        if tag in _BLOCK or tag in _HEADINGS or tag in ("li", "br", "select", "textarea", "button", "option"):
            self._break()
        if tag == "pre":
            self.pre += 1
        if tag in _HEADINGS:
            self.out.append("#" * _HEADINGS[tag] + " ")
        elif tag == "li":
            self.out.append("- ")
        elif tag in ("td", "th"):
            self.out.append(" | ")
        elif tag == "a" and a.get("href"):
            self._close_link()
            self.link = (len(self.out), a["href"])
        elif tag == "img":
            self.out.append(f"![{a.get('alt', '')}]({a.get('src', '')})")
        elif tag == "form":
            self.out.append(f'[form method="{(a.get("method") or "get").upper()}"{_attrs(pairs, ("action",))}]\n')
        elif tag == "input":
            self.out.append(f' [input type="{a.get("type") or "text"}"{_attrs(pairs, ("name", "value"))}]')
            self._break()
        elif tag in ("select", "textarea"):
            self.out.append(f" [{tag}{_attrs(pairs, ('name',))}] ")
        elif tag == "option":
            self.out.append(f"[option{_attrs(pairs, ('value',))}] ")
        elif tag == "button":
            self.out.append(f'[button type="{a.get("type") or "submit"}"{_attrs(pairs, ("name", "value"))}] ')

    def handle_endtag(self, tag: str) -> None:
        if tag == "head":
            self.head = False
            return
        if tag in _SKIP:
            self.skip = max(0, self.skip - 1)
            return
        if self.head or self.skip:
            return
        if tag == "a":
            self._close_link()
        elif tag == "pre":
            self.pre = max(0, self.pre - 1)
        if tag == "form":
            self.out.append("\n[/form]")
        if tag in _BLOCK or tag in _HEADINGS or tag in ("select", "textarea", "button"):
            self._break()

    def handle_data(self, data: str) -> None:
        if self.head or self.skip:
            return
        # Preformatted lines keep their indentation: each is marked here and
        # left unstripped by text().
        self.out.append(_PRE + data.replace("\n", "\n" + _PRE) if self.pre else re.sub(r"\s+", " ", data))

    # Comments, declarations and processing instructions are not text.
    def handle_comment(self, data: str) -> None:
        pass

    def text(self) -> str:
        self._close_link()
        lines = [line.replace(_PRE, "").rstrip() if line.startswith(_PRE)
                 else re.sub(r"[ \t]+", " ", line.replace(_PRE, "")).strip()
                 for line in "".join(self.out).split("\n")]
        text = re.sub(r"\n{3,}", "\n\n", "\n".join(lines))
        # a list item whose content starts with a block (a card's heading)
        text = re.sub(r"^- *\n+(?=\S)", "- ", text, flags=re.MULTILINE)
        return text.strip("\n") + "\n"


def html_to_text(html: str) -> str:
    """An HTML page as text, the way a header-blind, markup-blind fetch tool
    returns it (see the module docstring)."""
    parser = _Text()
    parser.feed(html.replace(_PRE, "\ufffd"))  # as a browser's parser replaces NUL
    parser.close()
    return parser.text()
