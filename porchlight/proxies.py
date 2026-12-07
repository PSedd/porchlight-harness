"""SOCKS5 exits for web cells (bench ``web_proxy = true``).

A proxy cell's agent traffic leaves the web rig's router through a SOCKS5
proxy (bench/router/socks_forward.py), so the site and Cloudflare see the
proxy's exit address instead of the bench's. The bench rotates through a
small pool, one proxy per run, so consecutive runs come from different
addresses, and a block the tripwire puts on one exit never lands on the
bench itself or on the next run.

Settings (environment, in the operator's key file):
  WEB_PROXIES     host:port of each SOCKS5 proxy, comma-separated, in rotation
                  order (4 or 5 is plenty: the bench unblocks each exit after
                  its run, so none is used up)
  WEB_PROXY_USER  the proxy service's user name  } secrets: only the router
  WEB_PROXY_PASS  the proxy service's password   } container gets them
docs/vm-setup.md ("Proxy exits") sets these up.
"""

from __future__ import annotations

import hashlib
import importlib.util
import secrets
import ssl
import threading
from pathlib import Path
from types import ModuleType

POOL_ENV, USER_ENV, PASS_ENV = "WEB_PROXIES", "WEB_PROXY_USER", "WEB_PROXY_PASS"
ENV = (POOL_ENV, USER_ENV, PASS_ENV)
# Cloudflare's own trace page: what address Cloudflare's edge sees for a
# client. The same edge serves the bench's zones, so it is the address the
# zone's rules will see, found without touching the site.
TRACE_HOST = "one.one.one.one"
_FORWARD = Path(__file__).resolve().parent.parent / "bench" / "router" / "socks_forward.py"


def _forward_module() -> ModuleType:
    """The router's own SOCKS5 client, so the bench and the router speak to
    the proxy the same way."""
    spec = importlib.util.spec_from_file_location("socks_forward", _FORWARD)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def parse_pool(text: str) -> list[str]:
    pool = [p.strip() for p in text.split(",") if p.strip()]
    for p in pool:
        host, _, port = p.rpartition(":")
        if not host or not port.isdigit():
            raise ValueError(f"{POOL_ENV}: {p!r} is not host:port")
    return pool


def exit_address(proxy: str, user: str, password: str, timeout: float = 20.0) -> str:
    """The address Cloudflare sees for connections through ``proxy``."""
    fwd = _forward_module()
    host, _, port = proxy.rpartition(":")
    raw = fwd.socks5_connect((host, int(port)), user, password, TRACE_HOST, 443, timeout=timeout)
    raw.settimeout(timeout)
    with ssl.create_default_context().wrap_socket(raw, server_hostname=TRACE_HOST) as tls:
        tls.sendall(f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {TRACE_HOST}\r\nConnection: close\r\n\r\n".encode())
        reply = b""
        while chunk := tls.recv(65536):
            reply += chunk
    for line in reply.decode("utf-8", "replace").splitlines():
        if line.startswith("ip="):
            return line[3:].strip()
    raise OSError(f"no ip= line from {TRACE_HOST} through {proxy}")


def exit_id(address: str) -> str:
    """A short, stable stand-in for an exit address in meta.json, so analysis
    can see the exit change from run to run without the address itself."""
    return hashlib.sha256(address.encode()).hexdigest()[:12]


class Pool:
    """Hands out the proxies in turn, one run each, never one another run
    (another web lane) has in hand. Starts at a random place so batches do not
    all begin on the first proxy."""

    def __init__(self, proxies: list[str]) -> None:
        if not proxies:
            raise ValueError(f"{POOL_ENV} names no proxy")
        self._proxies, self._next = proxies, secrets.randbelow(len(proxies))
        self._busy: set[int] = set()
        self._lock = threading.Lock()

    def acquire(self) -> tuple[str, str]:
        """(label, host:port); label is proxy-N, its place in WEB_PROXIES."""
        with self._lock:
            for step in range(len(self._proxies)):
                i = (self._next + step) % len(self._proxies)
                if i not in self._busy:
                    self._busy.add(i)
                    self._next = i + 1
                    return f"proxy-{i + 1}", self._proxies[i]
        raise RuntimeError("every proxy in WEB_PROXIES is in use")

    def release(self, label: str) -> None:
        with self._lock:
            self._busy.discard(int(label.split("-")[1]) - 1)
