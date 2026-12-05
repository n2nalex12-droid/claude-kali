"""Authentication & session tools (6)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time

from core.base import BaseTool, register
from core.http import HttpClient
from core.wordlists import get as wl_get

FORM_RE = re.compile(r"<form[^>]*>(.*?)</form>", re.S | re.I)
INPUT_RE = re.compile(r"<input[^>]*name=[\"']([\w\-\.\[\]]+)[\"']", re.I)
ACTION_RE = re.compile(r"<form[^>]*action=[\"']([^\"']*)[\"']", re.I)
METHOD_RE = re.compile(r"<form[^>]*method=[\"'](\w+)[\"']", re.I)
ERROR_WORDS = ["invalid", "incorrect", "wrong", "failed", "error", "denied",
               "unknown", "try again"]


def _find_login_form(ctx, cli):
    """Return (action_url, user_field, pass_field) or None."""
    for path in ("/", "/login", "/signin", "/admin", "/wp-login.php", "/user/login"):
        r = cli.get(ctx.url(path))
        if r.status == 0:
            continue
        for m in FORM_RE.finditer(r.body):
            frag = m.group(1)
            if not re.search(r"type=[\"']?password", frag, re.I):
                continue
            fields = INPUT_RE.findall(frag)
            pass_field = next((f for f in fields
                               if re.search(r"pass|pwd", f, re.I)), "password")
            user_field = next((f for f in fields if f != pass_field), "username")
            action = ACTION_RE.search(m.group(0))
            act = action.group(1) if action else path
            url = act if act.startswith("http") else ctx.url(act or path)
            return url, user_field, pass_field
    return None


@register
class LoginBruteforce(BaseTool):
    name = "login-bruteforce"
    category = "auth"
    description = "Top-10 weak credential check on the discovered login form."

    PAIRS = [("admin", "admin"), ("admin", "password"), ("admin", "123456"),
             ("admin", "admin123"), ("root", "root"), ("root", "toor"),
             ("test", "test"), ("user", "password"), ("admin", "letmein"),
             ("admin", "qwerty")]

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        found = _find_login_form(ctx, cli)
        if not found:
            self.add("info", "No login form found",
                     "Checked /, /login, /signin, /admin, /wp-login.php, /user/login.")
            return
        url, uf, pf = found
        # learn the failure signature
        base = cli.post(url, data={uf: "wsuser", pf: "wspass"}, allow_redirects=False)
        base_low = base.body.lower()
        base_has_error = any(w in base_low for w in ERROR_WORDS)
        base_status, base_len = base.status, len(base.body)
        cracked = None
        for user, pwd in self.PAIRS:
            r = cli.post(url, data={uf: user, pf: pwd}, allow_redirects=False)
            if r.status == 0:
                continue
            body_low = r.body.lower()
            has_error = any(w in body_low for w in ERROR_WORDS)
            success = False
            if 300 <= r.status < 400:
                loc = r.header("location").lower()
                success = "login" not in loc and "error" not in loc
            elif r.status == 200 and base_has_error and not has_error:
                success = True
            if success:
                cracked = (user, pwd)
                self.add("critical", f"Weak credentials accepted: {user}/{pwd}",
                         f"Login at {url} accepted default credentials.",
                         evidence=f"{uf}={user} {pf}={pwd}", url=url)
                break
        if not cracked:
            self.add("info", "No weak credentials accepted",
                     f"Tested {len(self.PAIRS)} top pairs on {url}.")


@register
class DefaultCreds(BaseTool):
    name = "default-creds"
    category = "auth"
    description = "Default credentials on known consoles (Tomcat, JBoss, Grafana, Adminer)."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        found_any = False
        # --- Tomcat manager (HTTP Basic) ---
        r = cli.get(ctx.url("/manager/html"), allow_redirects=False)
        if r.status == 401 and "basic" in r.header("www-authenticate", "").lower():
            for user, pwd in (("tomcat", "tomcat"), ("admin", "admin"),
                              ("manager", "manager"), ("admin", "password"),
                              ("tomcat", "s3cret")):
                token = base64.b64encode(f"{user}:{pwd}".encode()).decode()
                rr = cli.get(ctx.url("/manager/html"),
                             headers={"Authorization": f"Basic {token}"},
                             allow_redirects=False)
                if rr.status == 200:
                    self.add("high", f"Tomcat manager default credentials work ({user}:{pwd})",
                             "Full application-deployment access to the servlet container.",
                             url=ctx.url("/manager/html"))
                    found_any = True
                    break
        # --- JBoss jmx-console ---
        r = cli.get(ctx.url("/jmx-console/"))
        if r.status == 200 and re.search(r"jboss|jmx-console", r.body, re.I):
            self.add("high", "JBoss JMX console exposed without authentication",
                     "The JMX console allows remote code deployment.",
                     url=ctx.url("/jmx-console/"))
            found_any = True
        # --- phpMyAdmin ---
        r = cli.get(ctx.url("/phpmyadmin/"))
        if r.status == 200 and "phpmyadmin" in r.body.lower():
            self.add("medium", "phpMyAdmin exposed",
                     "Database admin interface is publicly reachable - restrict it.",
                     url=ctx.url("/phpmyadmin/"))
            found_any = True
        # --- Adminer ---
        r = cli.get(ctx.url("/adminer.php"))
        if r.status == 200 and "adminer" in r.body.lower():
            self.add("medium", "Adminer exposed", "Single-file DB manager is public.",
                     url=ctx.url("/adminer.php"))
            found_any = True
        # --- Grafana default admin/admin ---
        for p in ("/grafana/login", "/login"):
            r = cli.get(ctx.url(p))
            if r.status == 200 and "grafana" in r.body.lower():
                rr = cli.post(ctx.url("/api/login"),
                              data=json.dumps({"user": "admin", "password": "admin"}),
                              headers={"Content-Type": "application/json"})
                if rr.status == 200 and "Signed in" not in rr.body[:0]:
                    self.add("high", "Grafana default credentials work (admin/admin)",
                             "Default admin/admin accepted on the Grafana API.",
                             url=ctx.url("/api/login"))
                    found_any = True
                else:
                    self.add("low", "Grafana login exposed", "Login page reachable publicly.")
                found_any = True
                break
        if not found_any:
            self.add("info", "No known admin consoles detected",
                     "Tomcat/JBoss/phpMyAdmin/Adminer/Grafana checks did not match.")


@register
class BasicAuthBrute(BaseTool):
    name = "basic-auth-brute"
    category = "auth"
    description = "HTTP Basic authentication brute-force (top pairs, small and polite)."

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        targets = ["/", "/admin"]
        tested = False
        for path in targets:
            r = cli.get(ctx.url(path), allow_redirects=False)
            if r.status != 401 or "basic" not in r.header("www-authenticate", "").lower():
                continue
            tested = True
            passwords = wl_get("passwords", ctx.options.get("wordlists_dir"))
            pairs = [(u, p) for u in ("admin", "root", "test", "user")
                     for p in passwords[:8]]
            for user, pwd in pairs:
                token = base64.b64encode(f"{user}:{pwd}".encode()).decode()
                rr = cli.get(ctx.url(path),
                             headers={"Authorization": f"Basic {token}"},
                             allow_redirects=False)
                if rr.status == 200:
                    self.add("high", f"HTTP Basic auth cracked: {user}:{pwd}",
                             f"Basic auth on {path} accepted a top wordlist pair.",
                             evidence=f"{user}:{pwd}", url=ctx.url(path))
                    break
        if not tested:
            self.add("info", "No HTTP Basic auth detected", "Checked / and /admin.")


def _b64url_decode(segment: str):
    seg = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(seg.encode())


@register
class JwtAnalyzer(BaseTool):
    name = "jwt-analyzer"
    category = "auth"
    description = "JWT analysis: alg=none, weak HMAC secrets, missing expiry, kid tricks."

    def _collect_tokens(self, cli):
        tokens = []
        # query params on the target URL
        import urllib.parse
        parsed = urllib.parse.urlparse(self.ctx.target)
        for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
            if re.search(r"token|jwt|auth|access|id_token", k, re.I) and v.count(".") == 2:
                tokens.append(v)
        # homepage body + cookies
        r = cli.get(self.ctx.target)
        if r.status:
            tokens += re.findall(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-=]*",
                                 r.body)
            for v in re.findall(r"[Tt]oken=([^;,]+)", r.header("set-cookie")):
                if v.count(".") == 2:
                    tokens.append(v)
        # common token endpoints
        for p in ("/api/token", "/auth/token", "/jwt"):
            rr = cli.get(self.ctx.url(p))
            if rr.status == 200:
                m = re.search(r'"token"\s*:\s*"(eyJ[^"]+)"', rr.body)
                if m:
                    tokens.append(m.group(1))
        return list(dict.fromkeys(tokens))[:3]

    def run(self):
        cli = HttpClient(self.ctx)
        tokens = self._collect_tokens(cli)
        if not tokens:
            self.add("info", "No JWTs discovered",
                     "No tokens in query params, cookies, page body or token endpoints.")
            return
        secrets = wl_get("jwt_secrets", self.ctx.options.get("wordlists_dir"))
        for tok in tokens:
            try:
                head_b64, payload_b64, sig_b64 = tok.split(".")
                header = json.loads(_b64url_decode(head_b64))
                payload = json.loads(_b64url_decode(payload_b64))
            except Exception:
                continue
            alg = str(header.get("alg", ""))
            if alg.lower() == "none":
                self.add("high", "JWT uses alg=none",
                         "Token header says alg=none - server may accept unsigned tokens.",
                         evidence=tok[:80])
            if alg.startswith("HS"):
                for secret in secrets:
                    mac = hmac.new(secret.encode(),
                                   f"{head_b64}.{payload_b64}".encode(),
                                   hashlib.sha256).digest()
                    if base64.urlsafe_b64encode(mac).rstrip(b"=").decode() == sig_b64:
                        self.add("high", f"JWT signed with weak secret '{secret}'",
                                 "Any attacker can now forge valid tokens for any user.",
                                 evidence=f"secret={secret}")
                        break
            if "exp" not in payload:
                self.add("medium", "JWT has no exp (expiry) claim",
                         "Tokens may be replayable indefinitely.", evidence=tok[:60])
            kid = str(header.get("kid", ""))
            if "../" in kid or kid.startswith("/"):
                self.add("medium", "JWT kid parameter looks path-injectable",
                         "kid is used for file lookups - path traversal may forge keys.",
                         evidence=kid[:60])


@register
class SessionAnalysis(BaseTool):
    name = "session-analysis"
    category = "auth"
    description = "Cookie flag audit (Secure/HttpOnly/SameSite) + token entropy check."

    SESSION_NAMES = re.compile(r"sess|sid|session|auth|token|jwt|remember", re.I)

    def run(self):
        cli = HttpClient(self.ctx)
        r = cli.get(self.ctx.target, allow_redirects=False)
        if r.status == 0:
            return
        raw = r.header("set-cookie")
        if not raw:
            self.add("info", "No cookies set by the target", "Nothing to audit on the first response.")
            return
        import http.cookies
        chunks = re.split(r",(?=\s*[\w\-!$]+=\s*[^;,])", raw)
        audited = 0
        for chunk in chunks:
            jar = http.cookies.SimpleCookie()
            try:
                jar.load(chunk)
            except Exception:
                continue
            low_chunk = chunk.lower()
            for name, morsel in jar.items():
                value = morsel.value or ""
                is_session = bool(self.SESSION_NAMES.search(name))
                if is_session:
                    audited += 1
                    missing = []
                    if "secure" not in low_chunk:
                        missing.append("Secure")
                    if "httponly" not in low_chunk:
                        missing.append("HttpOnly")
                    if "samesite" not in low_chunk:
                        missing.append("SameSite")
                    if missing:
                        self.add("medium",
                                 f"Session cookie '{name}' missing flags: {', '.join(missing)}",
                                 "Session cookies without these flags are exposed to XSS/network theft.",
                                 evidence=chunk[:120])
                    if len(value) < 16:
                        self.add("low", f"Short session token '{name}'",
                                 f"Only {len(value)} chars - brute-forceable entropy.",
                                 evidence=f"{name}={value}")
        if audited == 0:
            self.add("info", "No session-like cookies found",
                     "Cookies present but none matched session-name patterns.")


@register
class HostHeaderAttack(BaseTool):
    name = "host-header-attack"
    category = "auth"
    description = "Host header trust: password-reset poisoning & cache attack reflection."

    EVIL = "websent-evil.example"

    def run(self):
        ctx = self.ctx
        cli = HttpClient(ctx)
        found = 0
        base = cli.get(ctx.target, allow_redirects=False)
        for headers, label in (({"Host": self.EVIL}, "Host"),
                               ({"X-Forwarded-Host": self.EVIL}, "X-Forwarded-Host")):
            r = cli.get(ctx.target, headers=headers, allow_redirects=False)
            if r.status == 0:
                continue
            loc = r.header("location")
            if loc and self.EVIL in loc.lower():
                self.add("high", f"{label} injection reflected in redirect",
                         "Attacker host lands in Location - cache poisoning / phishing vector.",
                         evidence=f"Location: {loc}", url=ctx.target)
                found += 1
            elif self.EVIL in r.body.lower() and \
                    ctx.host not in r.header("host", "").lower():
                if ctx.host.lower() in base.body.lower():
                    self.add("medium", f"{label} injection reflected in body",
                             "Links/generated content built from the attacker-supplied header "
                             "(e.g. password-reset links).", url=ctx.target)
                    found += 1
        if found == 0:
            self.add("info", "No Host header reflection detected",
                     "Host / X-Forwarded-Host did not influence the response.")
