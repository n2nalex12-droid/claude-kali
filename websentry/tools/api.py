"""API & web-service tools (6)."""
from __future__ import annotations

import json
import re
import time

from core.base import BaseTool, register
from core.http import HttpClient, raw_request
from core.wordlists import get as wl_get

INTROSPECTION_QUERY = {"query": "{ __schema { types { name } } }"}

GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/api/v1/graphql", "/api/v2/graphql",
                 "/graphiql", "/graphql/console", "/v1/graphql", "/altair",
                 "/api/graph", "/graphql/v1"]

SENSITIVE_API_RE = re.compile(
    r"admin|config|debug|internal|logs|export|tokens|settings|env|users|accounts", re.I)


@register
class GraphqlProbe(BaseTool):
    name = "graphql-probe"
    category = "api"
    description = "GraphQL endpoint discovery + introspection / GraphiQL exposure."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        found = 0
        for p in GRAPHQL_PATHS:
            url = ctx.url(p)
            r = cli.post(url, data=json.dumps(INTROSPECTION_QUERY),
                         headers={"Content-Type": "application/json"})
            if r.status == 0:
                continue
            if "__schema" in r.body:
                self.add("medium", f"GraphQL introspection enabled at {p}",
                         "The full schema is discoverable by anyone - map every query/mutation.",
                         evidence=r.body[:200], url=url)
                found += 1
            elif re.search(r'"errors"|must provide query', r.body, re.I):
                self.add("info", f"GraphQL endpoint found at {p} (introspection disabled)",
                         "Endpoint exists; schema is hidden.", url=url)
                found += 1
            elif r.status == 200 and "graphiql" in r.body.lower():
                self.add("info", f"GraphiQL IDE exposed at {p}",
                         "Interactive GraphQL IDE is public.", url=url)
                found += 1
            else:
                g = cli.get(url + "?query=%7B__typename%7D")
                if g.status == 200 and "__typename" in g.body:
                    self.add("info", f"GraphQL GET queries allowed at {p}",
                             "GET-based queries simplify CSRF-style attacks.", url=url)
                    found += 1
        if found == 0:
            self.add("info", "No GraphQL endpoints found",
                     f"Probed {len(GRAPHQL_PATHS)} paths.")


@register
class RestFuzzer(BaseTool):
    name = "rest-fuzzer"
    category = "api"
    description = "Fuzz common REST paths; flag sensitive JSON endpoints."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        paths = wl_get("api_paths", ctx.options.get("wordlists_dir"))
        sensitive, normal = [], []
        for p in paths:
            r = cli.get(ctx.url("/" + p.lstrip("/")), allow_redirects=False)
            if r.status != 200:
                continue
            looks_json = r.body.strip().startswith(("{", "[")) or \
                "application/json" in r.header("content-type")
            if looks_json:
                if SENSITIVE_API_RE.search(p):
                    sensitive.append((p, r.body[:100]))
                else:
                    normal.append(p)
        for p, snippet in sensitive[:10]:
            self.add("medium", f"Sensitive API endpoint exposed: /{p}",
                     "Unauthenticated JSON endpoint for sensitive functionality.",
                     evidence=snippet, url=ctx.url("/" + p))
        if normal:
            self.add("low", f"{len(normal)} API endpoints answered with JSON",
                     "Review for auth requirements and excessive data exposure.",
                     evidence="; ".join("/" + p for p in normal[:15]))
        if not sensitive and not normal:
            self.add("info", "No JSON API endpoints found",
                     f"Probed {len(paths)} API paths.")


@register
class CorsCheck(BaseTool):
    name = "cors-check"
    category = "api"
    description = "CORS misconfiguration: origin reflection, null origin, wildcard+credentials."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        # probe the homepage plus the most common JSON endpoints
        endpoints = [ctx.target, "/api/v1/users", "/api/user", "/api/v1/me",
                     "/api", "/api/v1/admin", "/api/v2/users"]
        tests = [
            {"Origin": "https://websent-evil.example"},
            {"Origin": "null"},
            {"Origin": f"https://{ctx.host}.websent-evil.example"},
        ]
        results = []
        for ep in endpoints:
            url = ep if ep.startswith("http") else ctx.url(ep)
            for headers in tests:
                r = cli.get(url, headers=headers, allow_redirects=False)
                acao = r.header("access-control-allow-origin")
                acac = r.header("access-control-allow-credentials", "").lower() == "true"
                if not acao:
                    continue
                origin = headers["Origin"]
                if acao == origin and acac:
                    self.add("high", "CORS reflects arbitrary origin with credentials",
                             f"Origin '{origin}' echoed together with "
                             "Access-Control-Allow-Credentials: true - full data theft.",
                             evidence=f"ACAO={acao} ACAC=true", url=url)
                    return
                if acao == "*" and acac:
                    self.add("high", "CORS wildcard with credentials",
                             "Wildcard origin combined with credentials is not browser-safe "
                             "and often signals misconfig.", url=url)
                    return
                if acao == origin:
                    results.append(f"{url} reflects '{origin}' (no credentials)")
                elif acao == "*":
                    self.add("low", "CORS allows any origin (wildcard)",
                             "No credentials allowed; risk limited to public data.", url=url)
                    return
        if results:
            self.add("medium", "CORS origin reflection observed",
                     "; ".join(results[:3]), url=ctx.target)
        else:
            self.add("info", "No CORS misconfiguration detected",
                     "No permissive Access-Control headers observed.")


@register
class WebsocketScan(BaseTool):
    name = "websocket-scan"
    category = "api"
    description = "WebSocket endpoints: discovery + cross-origin upgrade check."

    WS_RE = re.compile(r"(?:wss?://[^\"'\s<>]+)")

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        candidates = []
        r = cli.get(ctx.target)
        if r.status:
            for u in self.WS_RE.findall(r.body)[:4]:
                import urllib.parse
                pu = urllib.parse.urlparse(u)
                port = pu.port or (443 if pu.scheme == "wss" else 80)
                candidates.append((pu.hostname, port, pu.path or "/", pu.scheme == "wss"))
        for p in ("/ws", "/websocket", "/socket.io/"):
            candidates.append((ctx.host, ctx.port, p, ctx.scheme == "https"))
        open_ws = 0
        for host, port, path, tls in candidates[:6]:
            payload = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n"
                       "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                       "Sec-WebSocket-Version: 13\r\n"
                       "Origin: https://websent-evil.example\r\n\r\n").encode()
            resp = raw_request(host, port, payload, use_tls=tls, timeout=5, read_wait=2)
            if not resp:
                continue
            first_line = resp.split(b"\r\n", 1)[0]
            if b"101" in first_line:
                self.add("medium",
                         f"WebSocket accepts cross-origin upgrade: {path}",
                         "Handshake completed with an attacker Origin - WS hijacking may be possible.",
                         evidence=first_line.decode("utf-8", "replace"),
                         url=f"{'wss' if tls else 'ws'}://{host}:{port}{path}")
                open_ws += 1
            elif b"403" in first_line or b"401" in first_line:
                self.add("info", f"WebSocket endpoint exists but rejects cross-origin: {path}",
                         "Origin check present - good.", url=f"{'wss' if tls else 'ws'}://{host}:{port}{path}")
                open_ws += 1
        if open_ws == 0:
            self.add("info", "No WebSocket endpoints found",
                     "No ws:// URLs in the page and common paths did not upgrade.")


@register
class ApiVersionCheck(BaseTool):
    name = "api-version-check"
    category = "api"
    description = "Detect live API versions; old versions often stay unpatched."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        paths = ["/api/v1", "/api/v2", "/api/v3", "/api/v4", "/api/v5",
                 "/v1", "/v2", "/v3"]
        live = []
        for p in paths:
            r = cli.get(ctx.url(p), allow_redirects=False)
            if r.status in (200, 401, 403):
                live.append(f"{p} ({r.status})")
        if live:
            self.add("info", f"{len(live)} API version paths live",
                     "Old versions frequently keep unpatched vulnerabilities.",
                     evidence="; ".join(live))
            if len(live) >= 3:
                self.add("low", "Multiple API versions exposed simultaneously",
                         "Deprecate and disable outdated versions.", evidence="; ".join(live[:6]))
        else:
            self.add("info", "No versioned API paths detected", f"Probed {len(paths)} paths.")


@register
class RateLimitTest(BaseTool):
    name = "rate-limit-test"
    category = "api"
    description = "Burst 40 requests; verify throttling/429 behaviour."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        old_delay = ctx.delay
        ctx.delay = 0.0
        codes = []
        try:
            for _ in range(40):
                r = cli.get(ctx.target, allow_redirects=False)
                codes.append(r.status)
        finally:
            ctx.delay = old_delay
        throttled = sum(1 for c in codes if c in (429, 503))
        ok = sum(1 for c in codes if 200 <= c < 300)
        if throttled:
            self.add("info", f"Rate limiting active ({throttled}/40 throttled)",
                     "Server responded with 429/503 under burst.")
        elif ok >= 35:
            self.add("low", "No rate limiting observed",
                     "40 rapid requests all completed with 2xx - brute force/DoS-friendly.",
                     url=ctx.target)
        else:
            self.add("info", "Rate limiting inconclusive",
                     f"Status distribution: 2xx={ok}, throttled={throttled}, other={40 - ok - throttled}.")
