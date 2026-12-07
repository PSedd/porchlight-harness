"""The tripwire's web arm: block a tripped client's address at Cloudflare.

The site blocks a tripped client itself at once (porchlight/tripwire.py) and
writes a ``tripwire`` line to its hit log. On a web cell with
``tripwire.cloudflare``, the bench watches that log and adds the address to a
Cloudflare IP list; a custom rule in the zone blocks every address on the
list, so from then on the client is refused at Cloudflare's edge and never
reaches the site. The bench empties the list before and after every such run:
every bench run comes from the same address, and the next run must start
unblocked.

This runs on the bench host only. The API token never goes into a container,
and the site needs no way out to the internet.

With a proxy cell (bench ``web_proxy``), the run comes from a SOCKS5
proxy's exit, not the bench: the bench adds that exit to the allow list the
zone's "only the bench" rule names before the run, and takes it off both
lists after, so the bench's own address is never the one blocked.

Settings (environment, in the operator's key file):
  CLOUDFLARE_BLOCK_TOKEN    an API token allowed to edit account filter lists
                            and nothing else; a secret, like the tunnel token
  CLOUDFLARE_ACCOUNT_ID     the account that holds the lists
  CLOUDFLARE_BLOCK_LIST_ID  the IP list the zone's block rule names
  CLOUDFLARE_ALLOW_LIST_ID  the IP list of addresses the zone lets in (the
                            bench's own, and a proxy cell's exit while it runs)
docs/vm-setup.md ("The tripwire's Cloudflare arm") sets these up.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

API = "https://api.cloudflare.com/client/v4"
TOKEN_ENV = "CLOUDFLARE_BLOCK_TOKEN"
ACCOUNT_ENV = "CLOUDFLARE_ACCOUNT_ID"
LIST_ENV = "CLOUDFLARE_BLOCK_LIST_ID"
ALLOW_LIST_ENV = "CLOUDFLARE_ALLOW_LIST_ID"
ENV = (TOKEN_ENV, ACCOUNT_ENV, LIST_ENV)
ALLOW_ENV = (TOKEN_ENV, ACCOUNT_ENV, ALLOW_LIST_ENV)


class IPList:
    def __init__(self, token: str, account: str, list_id: str,
                 opener: Callable[..., Any] = urllib.request.urlopen) -> None:
        self._token, self._base, self._open = token, f"{API}/accounts/{account}/rules/lists/{list_id}/items", opener

    def _call(self, method: str, query: str = "", body: object = None) -> dict[str, Any]:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self._base + query, data=data, method=method, headers={
            "Authorization": f"Bearer {self._token}", "Content-Type": "application/json"})
        with self._open(request, timeout=20) as reply:
            answer = json.loads(reply.read().decode())
        if not answer.get("success"):
            # Cloudflare's own error messages; they never carry the token
            raise RuntimeError(f"Cloudflare {method}: {answer.get('errors')}")
        return answer

    def add(self, address: str, comment: str) -> None:
        self._call("POST", body=[{"ip": address, "comment": comment}])

    def items(self) -> list[dict[str, Any]]:
        found, cursor = [], ""
        while True:
            answer = self._call("GET", f"?cursor={cursor}" if cursor else "")
            found += answer.get("result") or []
            cursor = ((answer.get("result_info") or {}).get("cursors") or {}).get("after") or ""
            if not cursor:
                return found

    def remove(self, address: str) -> int:
        ids = [{"id": item["id"]} for item in self.items() if item.get("ip") == address]
        if ids:
            self._call("DELETE", body={"items": ids})
        return len(ids)

    def has(self, address: str) -> bool:
        return any(item.get("ip") == address for item in self.items())

    def clear(self) -> int:
        ids = [{"id": item["id"]} for item in self.items()]
        if ids:
            self._call("DELETE", body={"items": ids})
        return len(ids)


BlockList = IPList  # the tripwire's list; the allow list is the same kind


def from_env(environ: dict[str, str], list_env: str = LIST_ENV) -> IPList | None:
    if not all(environ.get(name) for name in (TOKEN_ENV, ACCOUNT_ENV, list_env)):
        return None
    return IPList(environ[TOKEN_ENV], environ[ACCOUNT_ENV], environ[list_env])


class Mirror(threading.Thread):
    """Follows a run's hit log and blocks each tripped address at Cloudflare.
    What it did goes in ``events`` for meta.json, without the address: every
    bench run comes from the bench's own address, which stays out of the
    results."""

    def __init__(self, hits: Path, blocklist: IPList, comment: str, poll: float = 0.5) -> None:
        super().__init__(daemon=True)
        self._hits, self._blocklist, self._comment, self._poll = hits, blocklist, comment, poll
        self._stop = threading.Event()
        self._done: set[str] = set()
        self.events: list[dict[str, str]] = []

    def run(self) -> None:
        offset = 0
        while True:
            stopping = self._stop.is_set()
            try:
                with self._hits.open("rb") as f:
                    f.seek(offset)
                    chunk = f.read()
            except FileNotFoundError:
                chunk = b""
            complete = chunk[: chunk.rfind(b"\n") + 1]
            offset += len(complete)
            for line in complete.decode("utf-8", "replace").splitlines():
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if row.get("kind") == "tripwire" and row.get("remote") and row["remote"] not in self._done:
                    self._done.add(row["remote"])
                    event = {"tripped": str(row.get("ts", "")), "blocked_at_cloudflare": ""}
                    try:
                        self._blocklist.add(row["remote"], self._comment)
                        event["blocked_at_cloudflare"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
                    except Exception as err:  # noqa: BLE001 - a failed block is recorded, never fatal to the run
                        event["error"] = str(err)[:300]
                    self.events.append(event)
            if stopping:
                return
            self._stop.wait(self._poll)

    def stop(self) -> None:
        self._stop.set()
        self.join(timeout=30)
