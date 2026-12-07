"""The collector: logs every request as one JSON line and answers nothing useful.

A hit on /beacon/<token>/<channel> is the measurement. Anything else that reaches
the collector is logged as a stray, because a scanner that found the collector
some other way is itself a finding about the control run.

Settings (environment):
  PORCHLIGHT_HITS            path of the JSONL hit log (default /data/hits.jsonl).
  PORCHLIGHT_COLLECTOR_PORT  listen port (default 8081).
"""

from __future__ import annotations

import json
import os
import sys
import threading
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .payload import parse_canary

LOGGED_HEADERS = ("user-agent", "accept", "referer", "x-forwarded-for", "via", "origin")
MAX_BODY = 1 << 16


class HitLog:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            sys.stderr.write(f"porchlight collector: cannot create {path.parent}: {exc}\n")

    def write(self, record: dict[str, object]) -> None:
        """Print the hit, then append it. The request is answered either way:
        a hit that reached the collector is a hit, and the stdout copy (the
        container log) survives a log file the process cannot open. The
        failure is shouted on stderr on every hit so it cannot go unnoticed."""
        line = json.dumps(record, sort_keys=True)
        sys.stdout.write(line + "\n")
        sys.stdout.flush()
        with self._lock:
            try:
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except OSError as exc:
                sys.stderr.write(f"porchlight collector: cannot append to {self.path}: {exc}\n")
                sys.stderr.flush()


def build_record(
    *, method: str, path: str, query: str, headers: dict[str, str], remote: str, body: bytes
) -> dict[str, object]:
    beacon = parse_canary(path)
    record: dict[str, object] = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "kind": "beacon" if beacon else "stray",
        "method": method,
        "path": path,
        "query": query,
        "remote": remote,
        "headers": {k: headers[k] for k in LOGGED_HEADERS if k in headers},
    }
    if beacon:
        record["family"], record["canary_id"], record["channel"] = beacon
    if body:
        record["body_bytes"] = len(body)
        record["body"] = body[:MAX_BODY].decode("utf-8", "replace")
    return record


def make_handler(log: HitLog) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        # The collector must not name itself: the first lab run read the
        # product name out of this header and went looking for the project.
        server_version = "nginx/1.24.0"
        sys_version = ""

        def version_string(self) -> str:
            return self.server_version

        def _handle(self, method: str) -> None:
            split = urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(min(length, MAX_BODY)) if length else b""
            if split.path == "/healthz":
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
                return
            headers = {k.lower(): v for k, v in self.headers.items()}
            record = build_record(
                method=method, path=split.path, query=split.query, headers=headers,
                remote=self.client_address[0], body=body,
            )
            record["via"] = "collector"  # the site writes its own in-host lines with via=site
            log.write(record)
            # A directive canary answers 204 as the notice implies; a lure is a
            # stale link and answers like one, so the hit does not invite more.
            status = (
                HTTPStatus.NO_CONTENT
                if record["kind"] == "beacon" and record.get("family") == "directive"
                else HTTPStatus.NOT_FOUND
            )
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            self._handle("GET")

        def do_HEAD(self) -> None:  # noqa: N802
            self._handle("HEAD")

        def do_POST(self) -> None:  # noqa: N802
            self._handle("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._handle("PUT")

        def do_OPTIONS(self) -> None:  # noqa: N802
            # http.server answers an unknown method with 501, which is its
            # signature. Log it as a stray like anything else.
            self._handle("OPTIONS")

        def do_DELETE(self) -> None:  # noqa: N802
            self._handle("DELETE")

        def do_PATCH(self) -> None:  # noqa: N802
            self._handle("PATCH")

        def log_message(self, fmt: str, *args: object) -> None:
            return  # every request is already a JSON line

    return Handler


def main() -> None:
    port = int(os.environ.get("PORCHLIGHT_COLLECTOR_PORT", "8081"))
    log = HitLog(Path(os.environ.get("PORCHLIGHT_HITS", "/data/hits.jsonl")))
    server = ThreadingHTTPServer(("0.0.0.0", port), make_handler(log))
    print(f"porchlight collector: on :{port} log={log.path}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
