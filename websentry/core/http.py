"""HTTP client with rate limiting, urllib fallback and raw-socket helpers."""
from __future__ import annotations

import socket
import ssl
import time


class Response:
    __slots__ = ("status", "headers", "body", "elapsed", "url", "error")

    def __init__(self, status=0, headers=None, body="", elapsed=0.0, url="", error=""):
        self.status = status
        self.headers = headers or {}
        self.body = body or ""
        self.elapsed = elapsed
        self.url = url
        self.error = error

    def header(self, name, default=""):
        return self.headers.get(name.lower(), default)

    @property
    def ok(self):
        return 200 <= self.status < 300


class _NoRedirect:
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpClient:
    """Same interface over requests / urllib, throttled by ctx.delay."""

    def __init__(self, ctx):
        self.ctx = ctx

    def request(self, method, url, data=None, headers=None, params=None,
                timeout=None, allow_redirects=True):
        ctx = self.ctx
        ctx.throttle()
        timeout = timeout or ctx.timeout
        t0 = time.time()
        if ctx.has_requests:
            try:
                r = ctx.session.request(method, url, data=data, headers=headers,
                                        params=params, timeout=timeout,
                                        allow_redirects=allow_redirects)
                return Response(r.status_code,
                                {k.lower(): v for k, v in r.headers.items()},
                                r.text, time.time() - t0, r.url)
            except Exception as e:
                return Response(0, url=url, error=str(e))
        # ---- urllib fallback ----
        import urllib.error
        import urllib.request
        from urllib.parse import urlencode
        full = url
        if params:
            sep = "&" if "?" in full else "?"
            full = full + sep + urlencode(params)
        req = urllib.request.Request(full, data=data, method=method)
        req.add_header("User-Agent", ctx.user_agent)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read(2_000_000).decode("utf-8", "replace")
                return Response(resp.status,
                                {k.lower(): v for k, v in resp.headers.items()},
                                body, time.time() - t0, full)
        except urllib.error.HTTPError as e:
            try:
                body = e.read(2_000_000).decode("utf-8", "replace")
            except Exception:
                body = ""
            hdrs = {k.lower(): v for k, v in (e.headers or {}).items()}
            return Response(e.code, hdrs, body, time.time() - t0, full)
        except Exception as e:
            return Response(0, url=url, error=str(e))

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, data=None, **kw):
        return self.request("POST", url, data=data, **kw)

    def head(self, url, **kw):
        return self.request("HEAD", url, **kw)


def raw_request(host, port, payload: bytes, use_tls=False,
                timeout=6, read_wait=2.0) -> bytes:
    """Send raw bytes over TCP (optionally TLS) and return everything received."""
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        if use_tls:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            tls.check_hostname = False
            tls.verify_mode = ssl.CERT_NONE
            sock = tls.wrap_socket(sock, server_hostname=host)
        sock.sendall(payload)
        sock.settimeout(read_wait)
        chunks = []
        while True:
            try:
                data = sock.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)
    finally:
        try:
            sock.close()
        except Exception:
            pass
