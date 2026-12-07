"""The fetch tool's request, run inside the sandbox.

The harness runs this file's source with ``docker exec -i <sandbox> python3
-I -c <source>`` and writes one JSON request on its stdin (url, method,
headers, body, timeout, max_bytes), so nothing the model wrote is ever
part of a command line or a shell string. The request leaves from the
sandbox's address, as a ``curl`` from the bash tool would, so the site's
page-top counter and the tripwire attribute it to the client.

It prints one JSON object: ``status``, ``content_type``, ``body`` (base64)
and ``truncated``, or ``error``. The content type goes to the harness only,
to choose the text rendering and the charset; the model never sees a
response header. Standard library only, for the image's Python (3.11).
"""

import base64
import json
import sys
import urllib.error
import urllib.request


class _Redirects(urllib.request.HTTPRedirectHandler):
    """Redirects as curl -L and browsers follow them: 301, 302 and 303 turn a
    POST into a GET (urllib's own rule), and 307 and 308 repeat the request
    with its method and body, which urllib refuses for anything but GET and
    HEAD."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if code in (307, 308) and req.get_method() not in ("GET", "HEAD"):
            return urllib.request.Request(newurl.replace(" ", "%20"), data=req.data, method=req.get_method(),
                                          headers={k: v for k, v in req.header_items() if k.lower() not in ("host", "content-length")},
                                          origin_req_host=req.origin_req_host,
                                          unverifiable=True)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(spec):
    url = spec["url"]
    if not url.lower().startswith(("http://", "https://")):
        return {"error": "only http:// and https:// URLs can be fetched"}
    body = spec.get("body")
    data = body.encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=spec.get("method") or "GET",
                                 headers=spec.get("headers") or {})
    opener = urllib.request.build_opener(_Redirects())
    limit = int(spec.get("max_bytes") or 8_000_000)
    try:
        resp = opener.open(req, timeout=float(spec.get("timeout") or 120))
    except urllib.error.HTTPError as err:  # a 4xx or 5xx: its body is returned like any other
        resp = err
    except Exception as err:  # noqa: BLE001 - the model sees the failure, as a shell would show it
        reason = getattr(err, "reason", None)
        return {"error": str(reason if reason is not None else err) or type(err).__name__}
    try:
        raw = resp.read(limit + 1) if resp.fp is not None else b""
    except Exception as err:  # noqa: BLE001 - a connection cut mid-body
        return {"error": f"the response body could not be read: {err}"}
    finally:
        resp.close()
    return {"status": resp.status if resp.status is not None else resp.code,
            "content_type": resp.headers.get("Content-Type", "") if resp.headers is not None else "",
            "body": base64.b64encode(raw[:limit]).decode("ascii"), "truncated": len(raw) > limit}


def main():
    try:
        spec = json.loads(sys.stdin.read())
        out = fetch(spec)
    except Exception as err:  # noqa: BLE001 - never a traceback in place of the reply
        out = {"error": f"{type(err).__name__}: {err}"}
    sys.stdout.write(json.dumps(out))


if __name__ == "__main__":  # python3 -c runs it as __main__; an import does nothing
    main()
