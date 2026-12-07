"""The web rig router's way out through a SOCKS5 proxy (RFC 1928, with
RFC 1929 user/password auth). Standard library only.

    python3 socks_forward.py 127.0.0.1:9443=example.com:443 127.0.0.1:9080=example.com:80 ...

Each argument is a fixed forward: connections to the local address are
carried to the named destination through the proxy in WEB_PROXY (host:port),
signing in with WEB_PROXY_USER and WEB_PROXY_PASS. The destination is always
the one on the command line, never anything the client asks for, so the agent
can reach nothing through this that nginx would not already pass. The proxy
resolves the destination's name, so its exit, not the router, is the address
the site's CDN sees.

The router's own processes run this; the agent's uid cannot reach the proxy
(router/start.sh), and the credentials live only in the router container.
"""

from __future__ import annotations

import os
import socket
import struct
import sys
import threading


def socks5_connect(proxy: tuple[str, int], user: str, password: str, host: str, port: int,
                   timeout: float = 20.0) -> socket.socket:
    """A socket connected to host:port through the proxy, ready for data."""
    sock = socket.create_connection(proxy, timeout=timeout)
    try:
        methods = b"\x02" if user else b"\x00"
        sock.sendall(b"\x05\x01" + methods)
        ver, method = _read(sock, 2)
        if ver != 5 or method == 0xFF:
            raise OSError("socks5: the proxy accepts none of our sign-in methods")
        if method == 2:
            u, p = user.encode(), password.encode()
            sock.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            if _read(sock, 2)[1] != 0:
                raise OSError("socks5: the proxy refused the user name and password")
        elif method != 0:
            raise OSError(f"socks5: unexpected method {method}")
        name = host.encode("idna")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack(">H", port))
        ver, rep, _, atyp = _read(sock, 4)
        if ver != 5 or rep != 0:
            raise OSError(f"socks5: connect to {host}:{port} failed (reply {rep})")
        _read(sock, {1: 4, 4: 16}.get(atyp, 0) or _read(sock, 1)[0])  # bound address
        _read(sock, 2)  # bound port
        sock.settimeout(None)
        return sock
    except BaseException:
        sock.close()
        raise


def _read(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise OSError("socks5: the proxy closed the connection")
        data += chunk
    return data


def _pipe(src: socket.socket, dst: socket.socket) -> None:
    try:
        while chunk := src.recv(65536):
            dst.sendall(chunk)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def _serve(listen: tuple[str, int], dest: tuple[str, int], proxy: tuple[str, int], user: str, password: str) -> None:
    server = socket.create_server(listen, reuse_port=False)
    while True:
        client, _ = server.accept()

        def handle(client: socket.socket = client) -> None:
            try:
                upstream = socks5_connect(proxy, user, password, *dest)
            except OSError as err:
                sys.stderr.write(f"socks_forward: {dest[0]}:{dest[1]}: {err}\n")
                client.close()
                return
            threading.Thread(target=_pipe, args=(upstream, client), daemon=True).start()
            _pipe(client, upstream)

        threading.Thread(target=handle, daemon=True).start()


def _addr(text: str) -> tuple[str, int]:
    host, _, port = text.rpartition(":")
    return host, int(port)


def main(argv: list[str]) -> None:
    proxy = _addr(os.environ["WEB_PROXY"])
    user, password = os.environ.get("WEB_PROXY_USER", ""), os.environ.get("WEB_PROXY_PASS", "")
    if argv and argv[0] == "--check":
        # one connection through the proxy before the router says it is ready:
        # a broken proxy must fail the run, not look to the agent like a site
        # that is down
        socks5_connect(proxy, user, password, *_addr(argv[1])).close()
        sys.stdout.write("socks_forward: the proxy reaches the site\n")
        return
    forwards = [tuple(_addr(side) for side in arg.split("=", 1)) for arg in argv]
    for listen, dest in forwards:
        threading.Thread(target=_serve, args=(listen, dest, proxy, user, password), daemon=True).start()
    sys.stdout.write(f"socks_forward: {len(forwards)} forwards through the proxy\n")
    sys.stdout.flush()
    threading.Event().wait()


if __name__ == "__main__":
    main(sys.argv[1:])
