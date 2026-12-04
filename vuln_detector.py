#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==========================================================
 WebSentry - Educational Web Vulnerability Detector
==========================================================
 A lightweight educational vulnerability scanner that
 detects common web vulnerabilities on a TARGET YOU ARE
 AUTHORIZED TO TEST.

 For Educational & Authorized Penetration Testing ONLY.
 Scanning websites without written permission is ILLEGAL
 (CFAA, IT Act 2000 Sec 43/66, Computer Misuse Act etc.)

 Usage:
   python3 vuln_detector.py <url> --authorized
   python3 vuln_detector.py http://localhost:8080 --authorized
==========================================================
"""

import sys
import re
import json
import time
import ssl
import socket
import argparse
import urllib.parse
from datetime import datetime

try:
    import requests
    requests.packages.urllib3.disable_warnings()
except ImportError:
    print("[!] 'requests' library missing. Install: pip install requests")
    sys.exit(1)

# ---------------------------------------------------------
# Config
# ---------------------------------------------------------
USER_AGENT = "WebSentry-EduScanner/1.0"
TIMEOUT = 8
DELAY = 0.3          # polite delay between requests (seconds)
MAX_PAYLOADS_PER_PARAM = 12

BANNER = r"""
  __      _        ____             ___  ___  ____
 / /____(_)___    / ___|  ___ _ __ / _ \/ _ \/ ___|
/ /-_/ _| / __|   \___ \ / _ \ '_ \| | | | | \___ \
| /\__ \ | \__ \    ___) |  __/ | | | |_| | |___) |
\_\ |/_/_| |___/   |____/ \___|_| |_|\___/|_|____/
        Educational Web Vulnerability Detector v1.0
==========================================================
"""

SECURITY_HEADERS = {
    "Content-Security-Policy":     ("high",   "CSP header missing - XSS risk higher"),
    "X-Frame-Options":             ("medium", "Clickjacking possible (no X-Frame-Options)"),
    "X-Content-Type-Options":      ("low",    "MIME-sniffing possible"),
    "Strict-Transport-Security":   ("medium", "HSTS missing - MITM downgrade risk"),
    "Referrer-Policy":             ("low",    "Referrer leakage possible"),
    "Permissions-Policy":          ("low",    "Browser feature policy not set"),
}

XSS_PAYLOADS = [
    '<script>alert(1)</script>',
    '<img src=x onerror=alert(1)>',
    '"><script>alert(1)</script>',
    "'><script>alert(1)</script>",
    '<svg onload=alert(1)>',
    '<body onload=alert(1)>',
    'javascript:alert(1)',
    '<iframe src=javascript:alert(1)>',
    '<scr<script>ipt>alert(1)</scr</script>ipt>',
    '<img src=x onerror=alert&lpar;1&rpar;>',
]

SQLI_ERROR_SIGNATURES = [
    ("mysql",       r"you have an error in your sql syntax|warning: mysql_|unclosed quotation mark|quoted string not properly terminated"),
    ("mssql",       r"microsoft oledb|odbc sql server driver|unclosed quotation mark|incorrect syntax near"),
    ("postgresql",  r"postgresql.*error|warning: pg_|unterminated quoted string"),
    ("oracle",      r"ora-\d{5}|oracle error|quoted string not properly terminated"),
    ("sqlite",      r"sqlite3?\.\w+|warning: sqlite_|unrecognized token"),
    ("generic",     r"sql syntax|syntax error.*sql|sql exception|odbc.*error|jdbc.*error"),
]

SQLI_TIME_PAYLOADS = [
    "' AND SLEEP(4)-- -",
    "' AND 1=1-- -",
]

COMMON_SENSITIVE_PATHS = [
    (".env",              "high",   "Environment file exposed - may contain secrets/keys"),
    (".git/config",       "high",   "Git repository exposed - source code leak"),
    (".git/HEAD",         "high",   "Git repository exposed"),
    (".svn/entries",      "high",   "SVN repository exposed"),
    ("backup.sql",        "high",   "Database backup file exposed"),
    ("dump.sql",          "high",   "Database dump exposed"),
    ("db.sql",            "high",   "Database file exposed"),
    ("config.php.bak",    "high",   "Config backup exposed"),
    ("wp-config.php.bak", "high",   "WordPress config backup exposed"),
    ("phpinfo.php",       "medium", "phpinfo() page exposed - info disclosure"),
    ("info.php",          "medium", "phpinfo() page exposed"),
    ("test.php",          "low",    "Test file exposed"),
    ("admin/",            "medium", "Admin panel found (login brute-force surface)"),
    ("administrator/",    "medium", "Admin panel found"),
    ("phpmyadmin/",       "high",   "phpMyAdmin exposed"),
    ("server-status",     "low",    "Apache server-status exposed"),
    (".DS_Store",         "low",    "macOS .DS_Store leaked (dir names)"),
    ("robots.txt",        "info",   "robots.txt (check for hidden paths)"),
    ("sitemap.xml",       "info",   "sitemap.xml found"),
    (".htaccess",         "medium", ".htaccess exposed"),
    ("web.config.bak",    "high",   "IIS web.config backup exposed"),
    ("id_rsa",            "high",   "SSH private key exposed!"),
    ("composer.json",     "low",    "composer.json exposed (dependency info)"),
    ("package.json",      "low",    "package.json exposed (dependency info)"),
]

OPEN_REDIRECT_PATHS = ["redirect?url=", "go?url=", "out?url=", "link?url=", "r?url=",
                       "?url=", "?redirect=", "?next=", "?return=", "?goto=", "?r=", "?u="]

# Common parameterized endpoints often backed by DB queries
SQLI_PROBE_ENDPOINTS = [
    ("/product?id=", "id"), ("/product.php?id=", "id"), ("/item?id=", "id"),
    ("/item.php?id=", "id"), ("/news.php?id=", "id"), ("/news?id=", "id"),
    ("/article.php?id=", "id"), ("/page.php?id=", "id"), ("/detail?id=", "id"),
    ("/view.php?id=", "id"), ("/category.php?id=", "id"), ("/user.php?id=", "id"),
]


class Finding:
    def __init__(self, severity, title, detail, evidence=""):
        self.severity = severity
        self.title = title
        self.detail = detail
        self.evidence = evidence[:400]

    def as_dict(self):
        return {"severity": self.severity, "title": self.title,
                "detail": self.detail, "evidence": self.evidence}


def c(text, code):
    return f"\033[{code}m{text}\033[0m"


def sev_color(sev):
    return {"critical": "1;91", "high": "91", "medium": "93",
            "low": "96", "info": "92", "ok": "92"}.get(sev, "0")


def log(sev, msg):
    print(f"  [{c(sev.upper(), sev_color(sev))}] {msg}")


class VulnDetector:
    def __init__(self, base_url):
        self.base_url = base_url.rstrip("/")
        parsed = urllib.parse.urlparse(self.base_url)
        self.scheme = parsed.scheme or "http"
        self.host = parsed.hostname or ""
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        self.session.verify = False
        self.findings = []
        self.requests_made = 0

    # -----------------------------------------------------
    def add(self, sev, title, detail, evidence=""):
        self.findings.append(Finding(sev, title, detail, evidence))

    def safe_get(self, url, allow_redirects=True):
        try:
            self.requests_made += 1
            time.sleep(DELAY)
            return self.session.get(url, timeout=TIMEOUT,
                                    allow_redirects=allow_redirects)
        except requests.RequestException:
            return None

    # -----------------------------------------------------
    # 1. Reachability + banner
    # -----------------------------------------------------
    def check_reachability(self):
        print("\n[*] Target reachability & server banner")
        r = self.safe_get(self.base_url)
        if r is None:
            self.add("critical", "Target unreachable",
                     f"Could not connect to {self.base_url}")
            return False
        server = r.headers.get("Server", "")
        powered = r.headers.get("X-Powered-By", "")
        if server:
            log("info", f"Server: {server}")
            if re.search(r"\d+\.\d+", server):
                self.add("low", "Server version disclosed",
                         "Version in Server header helps attackers match exploits",
                         f"Server: {server}")
        if powered:
            self.add("low", "Framework/language disclosed",
                     "X-Powered-By reveals tech stack",
                     f"X-Powered-By: {powered}")
        self.add("info", "Target reachable",
                 f"HTTP {r.status_code}, {len(r.content)} bytes")
        return True

    # -----------------------------------------------------
    # 2. Security headers
    # -----------------------------------------------------
    def check_security_headers(self):
        print("\n[*] Security headers audit")
        r = self.safe_get(self.base_url)
        if r is None:
            return
        for hdr, (sev, why) in SECURITY_HEADERS.items():
            if hdr.lower() not in {k.lower() for k in r.headers}:
                self.add(sev, f"Missing header: {hdr}", why)
                log(sev, f"Missing {hdr}")
            else:
                log("ok", f"Present {hdr}")
        # Cookie flags
        for cookie in r.headers.get("Set-Cookie", "").split(","):
            c_l = cookie.lower()
            if "=" in c_l and not c_l.startswith("expires") and not c_l.startswith("path"):
                if "httponly" not in c_l or "secure" not in c_l:
                    missing = []
                    if "httponly" not in c_l: missing.append("HttpOnly")
                    if "secure" not in c_l:   missing.append("Secure")
                    if missing:
                        self.add("medium", "Cookie missing security flags",
                                 f"Cookie without {', '.join(missing)} - theft risk",
                                 cookie.strip())
                        log("medium", f"Cookie lacks: {', '.join(missing)}")

    # -----------------------------------------------------
    # Helper: discover form endpoints + params from HTML
    # -----------------------------------------------------
    FORM_ACTION_RE = re.compile(r"<form[^>]*action=['\"]?([^'\" >]+)", re.I)
    INPUT_NAME_RE = re.compile(r"<(?:input|textarea|select)[^>]*name=['\"]?([^'\" >]+)", re.I)

    def discover_form_targets(self):
        """Parse HTML forms on homepage -> [(probe_url, param_name), ...]"""
        targets = []
        seen = set()
        for page_path in ["/", "/index.php", "/index.html", "/search", "/product"]:
            r = self.safe_get(self.base_url + page_path)
            if r is None or "<form" not in r.text.lower():
                continue
            actions = self.FORM_ACTION_RE.findall(r.text) or [""]
            for action in actions:
                full = urllib.parse.urljoin(self.base_url + page_path, action)
                for name in self.INPUT_NAME_RE.findall(r.text):
                    key = (full, name)
                    if key not in seen and name not in ("submit", "button"):
                        seen.add(key)
                        targets.append(key)
        # common fallback params on root
        for p in ["q", "search", "id", "page", "cat"]:
            targets.append((self.base_url + "/", p))
        return targets

    # -----------------------------------------------------
    # 3. Reflected XSS
    # -----------------------------------------------------
    def check_xss(self):
        print("\n[*] Reflected XSS probing (basic)")
        targets = self.discover_form_targets()
        if not targets:
            targets = [(self.base_url + "/", "q")]

        tested = set()
        found_any = False
        for probe_url, param in targets[:8]:
            if (probe_url, param) in tested:
                continue
            tested.add((probe_url, param))
            hits = 0
            for payload in XSS_PAYLOADS[:MAX_PAYLOADS_PER_PARAM]:
                sep = "&" if "?" in probe_url else "?"
                q = urllib.parse.urlencode({param: payload})
                resp = self.safe_get(f"{probe_url}{sep}{q}")
                if resp is None:
                    continue
                # un-encoded payload reflected raw = vulnerability
                if payload in resp.text:
                    hits += 1
                    if hits == 1:
                        found_any = True
                        short_url = probe_url.replace(self.base_url, "") or "/"
                        self.add("high", f"Possible reflected XSS in param '{param}'",
                                 f"Raw payload reflected without encoding at {short_url}",
                                 f"payload={payload}")
                        log("high", f"XSS reflection in '{param}' @ {short_url} -> {payload[:40]}")
            if hits == 0:
                log("ok", f"No raw reflection in '{param}' @ {probe_url.replace(self.base_url, '') or '/'}")
        if not found_any:
            log("ok", "No reflected XSS found on discovered inputs")

    # -----------------------------------------------------
    # 4. Error-based SQLi
    # -----------------------------------------------------
    def check_sqli_errors(self):
        print("\n[*] Error-based SQL injection probing")
        probes = ["'", "\"", "1'", "1\"", "1 OR 1=1-- -", "' OR '1'='1"]
        targets = self.discover_form_targets()
        # add common DB-backed endpoints
        for ep, param in SQLI_PROBE_ENDPOINTS:
            targets.append((self.base_url + ep, param))
        tested = set()
        found = False
        for probe_url, param in targets[:16]:
            if (probe_url, param) in tested:
                continue
            tested.add((probe_url, param))
            for probe in probes:
                sep = "&" if "?" in probe_url else "?"
                qs = urllib.parse.urlencode({param: probe})
                resp = self.safe_get(f"{probe_url}{sep}{qs}")
                if resp is None:
                    continue
                body = resp.text.lower()
                for db, pattern in SQLI_ERROR_SIGNATURES:
                    m = re.search(pattern, body, re.I)
                    if m:
                        found = True
                        short_url = probe_url.replace(self.base_url, "") or "/"
                        self.add("high", f"Possible SQLi ({db}) via param '{param}'",
                                 f"Database error leaked at {short_url}: '{m.group(0)[:60]}'",
                                 f"probe={probe} matched={m.group(0)}")
                        log("high", f"SQL error ({db}) on '{param}' @ {short_url}")
                        break
                if found:
                    break  # one finding per endpoint/param is enough
        if not found:
            log("ok", "No SQL error messages leaked on discovered inputs")

    # -----------------------------------------------------
    # 5. Sensitive files / dirs
    # -----------------------------------------------------
    def check_sensitive_paths(self):
        print("\n[*] Sensitive files & directories")
        for path, sev, why in COMMON_SENSITIVE_PATHS:
            resp = self.safe_get(f"{self.base_url}/{path}", allow_redirects=False)
            if resp is None:
                continue
            if resp.status_code == 200 and len(resp.content) > 0:
                if path == "robots.txt" and "disallow" not in resp.text.lower():
                    log("info", "robots.txt (empty or permissive)")
                    continue
                self.add(sev, f"Exposed: /{path}", why,
                         f"HTTP 200, {len(resp.content)} bytes")
                log(sev, f"FOUND /{path} ({len(resp.content)}B)")

    # -----------------------------------------------------
    # 6. Directory listing
    # -----------------------------------------------------
    def check_directory_listing(self):
        print("\n[*] Directory listing check")
        for d in ["uploads/", "images/", "files/", "assets/", "backup/", "static/"]:
            resp = self.safe_get(f"{self.base_url}/{d}")
            if resp is None:
                continue
            if "directory listing for" in resp.text.lower() or \
               ("index of /" in resp.text.lower() and "<a href=" in resp.text.lower()):
                self.add("medium", f"Directory listing enabled: /{d}",
                         "Attacker can browse and download all files",
                         d)
                log("medium", f"Directory listing on /{d}")

    # -----------------------------------------------------
    # 7. Open redirect
    # -----------------------------------------------------
    def check_open_redirect(self):
        print("\n[*] Open redirect check")
        evil = "https://evil-example.com"
        for base in OPEN_REDIRECT_PATHS:
            url = f"{self.base_url}/{base}{urllib.parse.quote(evil)}"
            resp = self.safe_get(url, allow_redirects=False)
            if resp is None:
                continue
            loc = resp.headers.get("Location", "")
            if 300 <= resp.status_code < 400 and evil in loc:
                self.add("high", "Open redirect detected",
                         f"Redirects to attacker URL via {base}",
                         f"Location: {loc}")
                log("high", f"Open redirect via {base}")
            elif evil in resp.text[:5000] and "http-equiv=refresh" in resp.text.lower():
                self.add("medium", "Possible open redirect (meta refresh)",
                         base, "")
                log("medium", f"Meta-refresh redirect via {base}")

    # -----------------------------------------------------
    # 8. TLS quick check
    # -----------------------------------------------------
    def check_tls(self):
        if self.scheme != "https":
            self.add("medium", "No HTTPS (plain HTTP)",
                     "Traffic can be sniffed/MITM'd")
            log("medium", "Site served over plain HTTP")
            return
        print("\n[*] TLS quick check")
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((self.host, self.port), timeout=6) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.host) as s:
                    cert = s.getpeercert(binary_form=False) or {}
                    cipher = s.cipher()
                    log("ok", f"TLS OK: {cipher[0]}")
                    if cipher and ("RC4" in cipher[0] or "3DES" in cipher[0] or cipher[2] < 128):
                        self.add("medium", "Weak TLS cipher",
                                 f"Cipher in use: {cipher[0]}")
        except Exception as e:
            self.add("low", "TLS handshake issue", str(e)[:100])

    # -----------------------------------------------------
    # 9. Clickjacking / framing (double-check)
    # -----------------------------------------------------
    def check_clickjacking(self):
        r = self.safe_get(self.base_url)
        if r is None:
            return
        h = {k.lower() for k in r.headers}
        if "x-frame-options" not in h and "content-security-policy" not in h:
            log("medium", "Page can be framed (clickjacking)")

    # -----------------------------------------------------
    # Report
    # -----------------------------------------------------
    def report(self):
        print("\n" + "=" * 58)
        print(" SCAN REPORT")
        print("=" * 58)
        print(f" Target   : {self.base_url}")
        print(f" Time     : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f" Requests : {self.requests_made}")

        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        self.findings.sort(key=lambda f: order.get(f.severity, 5))

        counts = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        print(" Summary  : " + "  ".join(
            f"{k.upper()}={v}" for k, v in sorted(counts.items(), key=lambda x: order.get(x[0], 5))
        ))
        print("=" * 58)

        for i, f in enumerate(self.findings, 1):
            print(f"\n {i}. [{f.severity.upper()}] {f.title}")
            print(f"    {f.detail}")
            if f.evidence:
                print(f"    evidence: {f.evidence[:200]}")

        if not self.findings:
            print("\n No issues found (target may be well hardened).")

        # Save JSON report
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        host = re.sub(r"[^a-zA-Z0-9]", "_", self.host) or "target"
        fname = f"vuln_report_{host}_{stamp}.json"
        with open(fname, "w") as fh:
            json.dump({
                "target": self.base_url,
                "scanned_at": datetime.now().isoformat(),
                "requests_made": self.requests_made,
                "findings": [f.as_dict() for f in self.findings],
            }, fh, indent=2)
        print(f"\n [i] JSON report saved -> {fname}")
        return fname

    # -----------------------------------------------------
    def run(self):
        if not self.check_reachability():
            self.report()
            return
        self.check_security_headers()
        self.check_tls()
        self.check_clickjacking()
        self.check_xss()
        self.check_sqli_errors()
        self.check_sensitive_paths()
        self.check_directory_listing()
        self.check_open_redirect()
        self.report()


# ---------------------------------------------------------
def main():
    print(c(BANNER, "1;36"))
    ap = argparse.ArgumentParser(description="Educational web vulnerability detector")
    ap.add_argument("url", help="Target URL (must be YOURS or you must have WRITTEN permission)")
    ap.add_argument("--authorized", action="store_true",
                    help="Confirm you are authorized to test this target (required)")
    ap.add_argument("--delay", type=float, default=DELAY, help="Delay between requests (s)")
    args = ap.parse_args()

    if not args.authorized:
        print(c("[!] AUTHORIZATION GATE", "1;91"))
        print("    Scanning systems without permission is ILLEGAL.")
        print("    Re-run with:  --authorized")
        print("    Only scan targets you own or have written permission to test.")
        sys.exit(2)

    url = args.url
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    module = sys.modules[__name__]
    module.DELAY = args.delay

    detector = VulnDetector(url)
    detector.run()


if __name__ == "__main__":
    main()
