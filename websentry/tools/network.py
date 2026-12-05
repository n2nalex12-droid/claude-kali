"""Network / protocol / configuration tools (9)."""
from __future__ import annotations

import datetime
import re
import socket
import ssl
import time

from core.base import BaseTool, register
from core.http import HttpClient

PASSWD_RE = re.compile(r"root:[x*]?:0:0:")


@register
class TlsAnalyzer(BaseTool):
    name = "tls-analyzer"
    category = "network"
    description = "TLS audit: deprecated protocols, cert expiry, hostname mismatch."

    def _connect(self, host, port, minv=None, maxv=None, verify=False):
        try:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname = verify
            c.verify_mode = ssl.CERT_REQUIRED if verify else ssl.CERT_NONE
            if minv is not None:
                c.minimum_version = minv
            if maxv is not None:
                c.maximum_version = maxv
            sock = socket.create_connection((host, port), timeout=6)
            try:
                return c.wrap_socket(sock, server_hostname=host)
            finally:
                pass
        except Exception:
            return None

    def run(self):
        ctx = self.ctx
        port = ctx.port if ctx.scheme == "https" else 443
        probe = self._connect(ctx.host, port)
        if probe is None:
            if ctx.scheme != "https":
                self.add("info", "No TLS listener detected",
                         f"No TLS handshake succeeded on {ctx.host}:{port}.")
            return
        probe.close()
        for ver, label, sev in ((ssl.TLSVersion.TLSv1, "TLSv1.0", "high"),
                                (ssl.TLSVersion.TLSv1_1, "TLSv1.1", "medium")):
            s = self._connect(ctx.host, port, minv=ver, maxv=ver)
            if s is not None:
                s.close()
                self.add(sev, f"{label} negotiation accepted",
                         f"Deprecated protocol {label} is still enabled; downgrade attacks possible.")
        cert = None
        try:
            s = self._connect(ctx.host, port, verify=True)
            if s is not None:
                cert = s.getpeercert()
                s.close()
        except ssl.SSLCertVerificationError:
            self.add("medium", "TLS certificate verification fails",
                     "Hostname mismatch, self-signed certificate, or untrusted chain "
                     "for a public visitor.")
        if cert:
            not_after = cert.get("notAfter")
            if not_after:
                try:
                    exp = datetime.datetime.strptime(
                        not_after, "%b %d %H:%M:%S %Y %Z").date()
                    days = (exp - datetime.date.today()).days
                    if days < 0:
                        self.add("medium", "TLS certificate expired",
                                 f"Expired on {exp.isoformat()} ({-days} days ago).")
                    elif days < 30:
                        self.add("low", "TLS certificate expires soon",
                                 f"Expires on {exp.isoformat()} (in {days} days).")
                except ValueError:
                    pass
        if ctx.scheme != "https":
            self.add("info", "HTTPS available on port 443",
                     "Target URL is plain HTTP although TLS works - redirect users to HTTPS.")


@register
class SecurityHeaders(BaseTool):
    name = "security-headers"
    category = "network"
    description = "Security response header audit (CSP, HSTS, nosniff, referrer policy)."

    CHECKS = [
        ("content-security-policy", "Content-Security-Policy missing", "low",
         "No CSP makes XSS impact much harder to contain."),
        ("strict-transport-security", "HSTS missing", "low",
         "Browsers may be tricked into plain HTTP (relevant for HTTPS sites)."),
        ("x-content-type-options", "X-Content-Type-Options missing", "low",
         "Browsers can MIME-sniff uploads into executable scripts."),
        ("referrer-policy", "Referrer-Policy missing", "low",
         "Full URLs may leak to third parties via the Referer header."),
        ("permissions-policy", "Permissions-Policy missing", "info",
         "Camera/microphone/geolocation permissions are unrestricted."),
    ]

    def run(self):
        r = HttpClient(self.ctx).get(self.ctx.target)
        if r.status == 0:
            self.add("high", "Target unreachable", r.error)
            return
        missing = 0
        for name, title, sev, note in self.CHECKS:
            if not r.header(name):
                missing += 1
                self.add(sev, title, note, url=self.ctx.target)
        if missing == 0:
            self.add("info", "All recommended security headers present", "Good hardening.")


@register
class ClickjackingCheck(BaseTool):
    name = "clickjacking-check"
    category = "network"
    description = "Framing protection: X-Frame-Options / CSP frame-ancestors."

    def run(self):
        r = HttpClient(self.ctx).get(self.ctx.target, allow_redirects=False)
        if r.status == 0:
            return
        xfo = r.header("x-frame-options").lower()
        csp = r.header("content-security-policy").lower()
        if not xfo and "frame-ancestors" not in csp:
            self.add("medium", "Page can be framed (clickjacking)",
                     "No X-Frame-Options and no CSP frame-ancestors - UI-redress attacks possible.",
                     url=self.ctx.target)
        else:
            self.add("info", "Framing protection present",
                     f"X-Frame-Options: {xfo or '-'} / CSP frame-ancestors set.")


@register
class HttpMethods(BaseTool):
    name = "http-methods"
    category = "network"
    description = "Dangerous HTTP methods: OPTIONS/TRACE/PUT/DELETE with safe probes."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        r = cli.request("OPTIONS", ctx.target, allow_redirects=False)
        allow = (r.header("allow") + "," + r.header("access-control-allow-methods")).upper()
        if allow.strip(","):
            risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH",
                                 "COPY", "MOVE") if re.search(rf"\b{m}\b", allow)]
            if risky:
                self.add("medium", "Risky HTTP methods advertised",
                         f"Allow/Access-Control-Allow-Methods advertises: {', '.join(risky)}",
                         url=ctx.target)
        tr = cli.request("TRACE", ctx.target, allow_redirects=False)
        if tr.status == 200 and re.search(r"TRACE\s+/", tr.body):
            self.add("high", "TRACE method enabled (Cross-Site Tracing)",
                     "Server echoes the full request including headers.", url=ctx.target)
        scratch = f"/websentry-probe-{int(time.time())}.txt"
        pr = cli.request("PUT", ctx.url(scratch), data=b"websentry probe",
                         headers={"Content-Type": "text/plain"}, allow_redirects=False)
        if pr.status in (200, 201, 204):
            self.add("high", "PUT upload accepted",
                     f"Server stored content at {scratch} - webshell planting risk.",
                     url=ctx.url(scratch))
            dr = cli.request("DELETE", ctx.url(scratch), allow_redirects=False)
            if dr.status in (200, 202, 204):
                self.add("high", "DELETE method accepted",
                         "Remote deletion of resources is allowed.", url=ctx.url(scratch))


@register
class RequestSmuggling(BaseTool):
    name = "request-smuggling"
    category = "network"
    description = "HTTP request smuggling differentials (CL.TE / TE.CL) - indicative only."

    def _exchange(self, payloads, tls, read_wait=2.5):
        import socket as _socket
        import ssl as _ssl
        try:
            s = _socket.create_connection((self.ctx.host, self.ctx.port), timeout=6)
            if tls:
                c = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
                c.check_hostname = False
                c.verify_mode = _ssl.CERT_NONE
                s = c.wrap_socket(s, server_hostname=self.ctx.host)
            out = []
            for p in payloads:
                s.sendall(p)
                s.settimeout(read_wait)
                buf = b""
                try:
                    while True:
                        d = s.recv(65536)
                        if not d:
                            break
                        buf += d
                except _socket.timeout:
                    pass
                out.append(buf)
            s.close()
            return out
        except Exception:
            return None

    def run(self):
        ctx = self.ctx
        tls = ctx.scheme == "https"
        host = ctx.host
        ctrl = self._exchange([f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode(),
                               f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()], tls)
        if not ctrl or not ctrl[0]:
            self.add("info", "Smuggling probe skipped",
                     "Could not establish a raw connection for the differential test.")
            return
        ctrl_ok = bool(ctrl[1])
        suspicious = False
        p1 = (f"POST /websentry-smug HTTP/1.1\r\nHost: {host}\r\nContent-Length: 6\r\n"
              "Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n0\r\n\r\nX").encode()
        p2 = f"GET /websentry-smug2 HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
        res = self._exchange([p1, p2], tls)
        if res:
            if res[0].count(b"HTTP/1.") >= 2:
                suspicious = True
            elif res[1]:
                first = res[1].split(b"\r\n", 1)[0]
                if b"400" in first or b"405" in first or b"501" in first:
                    suspicious = True
        timing = False
        if ctrl_ok:
            p3 = (f"POST /websentry-smug HTTP/1.1\r\nHost: {host}\r\nContent-Length: 4\r\n"
                  "Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n"
                  "\r\n1\r\nZ\r\n0\r\n\r\n").encode()
            res2 = self._exchange([p3, p2], tls, read_wait=4.0)
            timing = bool(res2) and not res2[1]
        if suspicious:
            self.add("medium", "Possible HTTP request smuggling (CL.TE desync)",
                     "Second pipelined request was altered after a CL+TE POST. "
                     "Confirm manually before reporting.", url=ctx.target)
        elif timing:
            self.add("medium", "Possible HTTP request smuggling (TE.CL desync)",
                     "Follow-up request timed out after a CL+TE POST - possible "
                     "front/back-end length disagreement. Confirm manually.", url=ctx.target)
        else:
            self.add("info", "No request-smuggling indicators",
                     "Differential probes behaved like a normal front-end.")


@register
class CacheDeception(BaseTool):
    name = "cache-deception"
    category = "network"
    description = "Web cache deception probe: .css path caching behaviour."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        r1 = cli.get(ctx.url(f"/websentry-{int(time.time())}.css"), allow_redirects=False)
        r2 = cli.get(ctx.url(f"/websentry-{int(time.time())}.css"), allow_redirects=False)
        cache_headers = [h for h in ("x-cache", "age", "cf-cache-status",
                                     "x-varnish", "x-drupal-cache") if r2.header(h)]
        if cache_headers:
            self.add("low", "Caching layer detected on sensitive-style paths",
                     f"Cache headers present ({', '.join(cache_headers)}). Test cache "
                     "deception manually on authenticated pages (path + .css).",
                     evidence=r2.header("x-cache") or r2.header("cf-cache-status"),
                     url=ctx.base_url)
        elif r1.status == 200 and r2.status == 200:
            self.add("info", "No caching layer detected on .css probe",
                     "Cache deception needs manual testing with authenticated cookies.")
        else:
            self.add("info", "Cache probe inconclusive", f"Statuses: {r1.status}/{r2.status}.")


@register
class CachePolicy(BaseTool):
    name = "cache-policy"
    category = "network"
    description = "Cache-Control audit on sensitive paths (missing no-store)."

    PATHS = ["/", "/login", "/admin", "/api/v1/users", "/account", "/profile"]

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        findings = []
        for p in self.PATHS:
            r = cli.get(ctx.url(p), allow_redirects=False)
            if r.status not in (200, 401, 403):
                continue
            cc = r.header("cache-control").lower()
            if not cc or ("no-store" not in cc and "private" not in cc):
                findings.append(f"{p} (Cache-Control: {cc or 'absent'})")
        if findings:
            self.add("low", "Sensitive responses may be cached",
                     "Intermediate caches/CDNs can store authenticated responses.",
                     evidence="; ".join(findings[:6]))
        else:
            self.add("info", "Cache-Control policy looks sensible",
                     "Sensitive paths send no-store/private.")


WAF_SIGNATURES = [
    ("Cloudflare", ["cf-ray", "attention required", "cloudflare"]),
    ("AWS WAF", ["x-amzn-waf", "awswaf"]),
    ("Sucuri", ["x-sucuri-id", "sucuri website firewall"]),
    ("Imperva/Incapsula", ["x-iinfo", "incap_ses", "incapsula"]),
    ("Akamai", ["akamai", "ak_bmsc"]),
    ("ModSecurity", ["mod_security", "not acceptable!"]),
    ("F5 BIG-IP", ["bigipserver", "the requested url was rejected"]),
    ("Barracuda", ["barra_counter_session", "barracuda"]),
    ("Wordfence", ["wordfence"]),
    ("CloudFront", ["cloudfront", "error: the request could not be satisfied"]),
    ("FortiWeb", ["fortiweb"]),
]


@register
class WafDetect(BaseTool):
    name = "waf-detect"
    category = "network"
    description = "WAF/CDN fingerprinting via benign malicious-looking probes."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        probes = [
            ctx.url("/?q=<script>alert(1)</script>"),
            ctx.url("/../../etc/passwd"),
            ctx.target,
        ]
        responses = [cli.get(p, allow_redirects=False) for p in probes]
        found = None
        for name, sigs in WAF_SIGNATURES:
            for r in responses:
                if r.status == 0:
                    continue
                blob = (r.header("server") + " " + " ".join(r.headers.values()) +
                        " " + r.body[:2000]).lower()
                hits = sum(1 for s in sigs if s in blob)
                if hits >= 2 or (hits >= 1 and any(s in blob for s in sigs[:1])):
                    found = (name, r.header("server"))
                    break
            if found:
                break
        if found:
            self.add("info", f"WAF/CDN detected: {found[0]}",
                     f"Payloads may be blocked or logged - tune technique accordingly. "
                     f"(Server: {found[1] or 'n/a'})")
        else:
            self.add("info", "No WAF detected",
                     "Malicious-looking probes were not blocked by any known WAF.")


@register
class InfoLeak(BaseTool):
    name = "info-leak"
    category = "network"
    description = "Information disclosure: stack traces, internal IPs, comments, source maps."

    STACK_RE = re.compile(
        r"(Traceback \(most recent call last|at [\w.$]+\([\w]+\.java:\d+\)|"
        r"Fatal error.*on line \d+|Warning:.*in /[\w./-]+\.php on line|"
        r"System\.Web\.Http[A-Za-z]*Exception|javax\.servlet|Call Stack)", re.I)
    INTERNAL_IP_RE = re.compile(
        r"\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|"
        r"127\.0\.0\.1)\b")
    COMMENT_RE = re.compile(
        r"<!--.*(password|secret|api[_-]?key|token|debug|todo|fixme).*-->", re.I)

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        r = cli.get(ctx.target)
        if r.status == 0:
            return
        found = 0
        m = self.STACK_RE.search(r.body)
        if m:
            self.add("medium", "Stack trace / debug output in response",
                     "Framework internals, paths and versions leak to attackers.",
                     evidence=r.body[m.start():m.start() + 150], url=ctx.target)
            found += 1
        m = self.INTERNAL_IP_RE.search(r.body)
        if m:
            self.add("low", "Internal IP disclosed in response",
                     f"Private address {m.group(1)} visible - helps network mapping.",
                     url=ctx.target)
            found += 1
        m = self.COMMENT_RE.search(r.body)
        if m:
            self.add("low", "Sensitive HTML comment found",
                     "Developer comments leak implementation details.",
                     evidence=r.body[m.start():m.start() + 120], url=ctx.target)
            found += 1
        # source maps
        from core.base import collect_scripts
        sm_found = []
        for label, code in collect_scripts(ctx, cli, max_files=5):
            if label == "[inline]":
                continue
            url = label if label.startswith("http") else \
                ctx.url(label if label.startswith("/") else "/" + label)
            rr = cli.get(url + ".map", allow_redirects=False)
            if rr.status == 200 and ("sources" in rr.body or "mappings" in rr.body):
                sm_found.append(url + ".map")
        if sm_found:
            self.add("medium", "Source maps exposed",
                     "Original source code recoverable from .map files.",
                     evidence="; ".join(sm_found[:4]))
            found += 1
        if found == 0:
            self.add("info", "No information disclosure found",
                     "Checked traces, IPs, comments and source maps.")
