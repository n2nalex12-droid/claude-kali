#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
=====================================================================
 WebSentry Practice Target - Deliberately Vulnerable Web Application
=====================================================================
AUTHORIZED SECURITY LAB ONLY - for localhost / private lab networks.

A single-file (Python stdlib only, no pip install needed) web app with
51 intentionally planted vulnerabilities (V01..V51) covering every
major bug class:

  - Injection: SQLi (auth bypass / UNION / blind), command injection,
    XXE, SSTI, insecure deserialization, HTML injection
  - XSS: reflected, stored, DOM (query + hash), SVG upload XSS
  - SSRF & redirects: SSRF (http + file://), open redirect, CRLF
  - Auth & Session: weak creds, no rate limit, forgeable session token,
    session fixation, cookie flags, JWT alg:none, JWT weak secret,
    predictable reset token, Host header poisoning, cookie auth bypass
  - Access Control: IDOR, unauthenticated internal endpoint, mass
    assignment privilege escalation
  - File Handling: path traversal, LFI, unrestricted upload, dir listing
  - Info Disclosure: .env, .git, backup.sql, robots.txt, debug endpoint,
    verbose tracebacks, server banner
  - API & GraphQL: excessive data exposure, introspection, sensitive
    fields, CORS misconfiguration
  - Business Logic: price tampering, negative quantity, race condition,
    coupon enumeration
  - Headers: missing security headers, clickjacking, cache deception

Usage:
    python3 test_server.py                 # run on http://127.0.0.1:8080
    python3 test_server.py --port 9000     # custom port
    python3 test_server.py --cheatsheet    # list all 51 planted bugs

Practice guide:  pentest-guide.md   (methodology, no spoilers)
Answer key:      answer-key.md      (exact PoC payloads, V01..V51)

!!! WARNING: Do NOT expose this server to the internet. V04 (command
!!! injection) and V07 (pickle deserialization) allow arbitrary command
!!! execution ON THE MACHINE RUNNING THIS SERVER - that is the point of
!!! the lab, so keep it local.
=====================================================================
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import pickle
import re
import sqlite3
import subprocess
import sys
import threading
import traceback
import urllib.parse
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LAB_DATA = os.path.join(BASE_DIR, "labdata")
UPLOAD_DIR = os.path.join(LAB_DATA, "uploads")
PAGES_DIR = os.path.join(LAB_DATA, "pages")
DOWNLOAD_DIR = os.path.join(LAB_DATA, "downloads")

APP_NAME = "SentryShop"
APP_VERSION = "1.0-beta build 20260501"
JWT_SECRET = "jwt_super_secret_123"

CONFIG = {
    "SECRET_KEY": "s3cr3t_app_key_9f27ab",
    "JWT_SECRET": JWT_SECRET,
    "DB_HOST": "10.0.0.12",
    "DB_PASSWORD": "sup3rsecret_prod",
    "SMTP_PASSWORD": "mailpass2026",
    "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
    "AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
}

# ---------------------------------------------------------------- state
DB_LOCK = threading.Lock()
DB = sqlite3.connect(":memory:", check_same_thread=False)

SESSIONS = {}            # token -> username
SESSION_LOCK = threading.Lock()

COMMENTS = [
    {"author": "alice", "text": "Great shop, fast delivery!"},
    {"author": "bob", "text": "Nice products, recommended."},
]

BALANCE = {"credit": 100.0}

COUPONS = {              # V47: check-then-act without any lock -> race
    "SAVE10":    {"value": 10.0, "used": False},
    "SAVE20":    {"value": 20.0, "used": False},
    "WELCOME50": {"value": 50.0, "used": False},
}

RESET_TOKENS = {}        # token -> email

SSTI_CONFIG = {
    "SECRET_KEY": "s3cr3t_app_key_9f27ab",
    "ENV": "production",
    "DB_PASSWORD": "sup3rsecret_prod",
}

CTYPES = {
    ".svg": "image/svg+xml", ".html": "text/html", ".htm": "text/html",
    ".txt": "text/plain", ".png": "image/png", ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg", ".gif": "image/gif", ".json": "application/json",
    ".pdf": "application/pdf", ".css": "text/css", ".xml": "application/xml",
}


def init_state():
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    os.makedirs(PAGES_DIR, exist_ok=True)
    os.makedirs(DOWNLOAD_DIR, exist_ok=True)

    DB.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT, "
               "role TEXT, email TEXT, ssn TEXT)")
    DB.executemany("INSERT INTO users VALUES (?,?,?,?,?,?)", [
        (1, "admin", "admin123", "admin", "admin@lab.local", "123-45-6789"),
        (2, "bob",   "password1", "user",  "bob@lab.local",   "987-65-4321"),
        (3, "eve",   "letmein",   "user",  "eve@lab.local",   "456-78-9012"),
    ])
    DB.execute("CREATE TABLE products (id INTEGER, name TEXT, price REAL, "
               "description TEXT)")
    DB.executemany("INSERT INTO products VALUES (?,?,?,?)", [
        (1, "UltraBook 14",         999.99, "thin and light laptop"),
        (2, "Gaming Mouse",          49.99, "rgb gaming mouse"),
        (3, "USB-C Dock",           129.50, "11-in-1 docking station"),
        (4, "Mechanical Keyboard",   89.00, "hot-swappable switches"),
        (5, "4K Monitor",           279.99, "27 inch monitor"),
        (6, "Laptop Sleeve",         19.99, "water resistant sleeve"),
    ])

    if not os.listdir(PAGES_DIR):
        with open(os.path.join(PAGES_DIR, "about.txt"), "w") as f:
            f.write("SentryShop was founded in 2019. Internal HQ: Building 7, "
                    "Cyber Park, Lab City.\nBackup server: 10.0.0.12\n")
        with open(os.path.join(PAGES_DIR, "contact.txt"), "w") as f:
            f.write("Support: support@lab.local\nPhone: +1-555-0100\n")
        with open(os.path.join(PAGES_DIR, "team.txt"), "w") as f:
            f.write("Team: Alice (CEO), Bob (CTO), Eve (Security)\n")
    if not os.listdir(DOWNLOAD_DIR):
        with open(os.path.join(DOWNLOAD_DIR, "report.txt"), "w") as f:
            f.write("Q1 sales report: revenue up 14 percent.\n")
        with open(os.path.join(DOWNLOAD_DIR, "invoice_2026.pdf"), "w") as f:
            f.write("%PDF-1.4 (stub invoice file for the lab)\n")
        with open(os.path.join(DOWNLOAD_DIR, "changelog.txt"), "w") as f:
            f.write("v1.0-beta: initial release\n")
    if not os.listdir(UPLOAD_DIR):
        with open(os.path.join(UPLOAD_DIR, "notes.txt"), "w") as f:
            f.write("uploaded sample file\n")


def api_key_for(username):
    return "sk_live_" + hashlib.md5(username.encode()).hexdigest()[:20]


# ------------------------------------------------------- vulnerability map
VULNS = [
    # (id, category, name, endpoint)
    ("V01", "Injection",        "SQL Injection - authentication bypass",        "POST /login"),
    ("V02", "Injection",        "SQL Injection - UNION-based data extraction",  "GET /products?q="),
    ("V03", "Injection",        "SQL Injection - blind boolean-based",          "GET /products?q="),
    ("V04", "Injection",        "OS command injection (RCE on lab host)",       "POST /ping"),
    ("V05", "Injection",        "XXE - external entity local file read",        "POST /xml"),
    ("V06", "Injection",        "SSTI - server-side template/format injection", "GET /ssti?name="),
    ("V07", "Injection",        "Insecure deserialization - pickle (RCE)",      "POST /deserialize"),
    ("V08", "Injection",        "HTML injection in card widget",                "GET /card?title=&body="),
    ("V09", "XSS",              "Reflected XSS",                                "GET /search?q="),
    ("V10", "XSS",              "Stored XSS in comments",                       "GET/POST /comments"),
    ("V11", "XSS",              "DOM XSS via query parameter",                  "GET /dom?q="),
    ("V12", "XSS",              "DOM XSS via location.hash",                    "GET /dom#<payload>"),
    ("V13", "XSS",              "Stored XSS via SVG/HTML file upload",          "POST /upload + GET /files/"),
    ("V14", "SSRF/Redirect",    "SSRF - reach internal admin service",          "GET /fetch?url="),
    ("V15", "SSRF/Redirect",    "SSRF - file:// scheme local file read",        "GET /fetch?url=file://"),
    ("V16", "SSRF/Redirect",    "Open redirect",                                "GET /redirect?to="),
    ("V17", "SSRF/Redirect",    "HTTP response splitting / CRLF injection",     "GET /jump?next="),
    ("V18", "Auth/Session",     "Weak default credentials",                     "POST /login"),
    ("V19", "Auth/Session",     "No rate limiting / lockout (brute force)",     "POST /login"),
    ("V20", "Auth/Session",     "Forgeable base64 session token",               "Cookie: session="),
    ("V21", "Auth/Session",     "Session fixation on login",                    "POST /login"),
    ("V22", "Auth/Session",     "Session cookie without HttpOnly/Secure/SameSite", "global"),
    ("V23", "Auth/Session",     "JWT alg=none accepted (no signature check)",   "POST /jwt/verify"),
    ("V24", "Auth/Session",     "JWT weak HMAC secret (leaked in /.env, /debug)","/jwt/login"),
    ("V25", "Auth/Session",     "Predictable password reset token (md5+date)",  "GET /reset"),
    ("V26", "Auth/Session",     "Host header poisoning of reset link",          "POST /reset"),
    ("V27", "Auth/Session",     "Admin bypass via guessable is_admin cookie",   "GET /admin"),
    ("V28", "Access Control",   "IDOR - read any user profile without auth",    "GET /profile?id="),
    ("V29", "Access Control",   "Unauthenticated internal admin endpoint",      "GET /admin-internal"),
    ("V30", "Access Control",   "Mass assignment - role escalation via API",    "POST /api/user/update"),
    ("V31", "File Handling",    "Path traversal - arbitrary file read",         "GET /download?file="),
    ("V32", "File Handling",    "LFI - local file inclusion",                   "GET /view?page="),
    ("V33", "File Handling",    "Unrestricted file upload (any type)",          "POST /upload"),
    ("V34", "File Handling",    "Directory listing of uploads",                 "GET /files/"),
    ("V35", "Info Disclosure",  "Exposed .env with secrets",                    "GET /.env"),
    ("V36", "Info Disclosure",  "Exposed .git metadata",                        "GET /.git/config"),
    ("V37", "Info Disclosure",  "Exposed DB backup with credentials",           "GET /backup.sql"),
    ("V38", "Info Disclosure",  "robots.txt reveals hidden paths",              "GET /robots.txt"),
    ("V39", "Info Disclosure",  "Debug endpoint leaks secrets + env",           "GET /debug"),
    ("V40", "Info Disclosure",  "Verbose error traceback",                      "GET /error?code="),
    ("V41", "API & GraphQL",    "API excessive data exposure (b64 passwords)",  "GET /api/users"),
    ("V42", "API & GraphQL",    "GraphQL introspection enabled",                "POST /graphql"),
    ("V43", "API & GraphQL",    "GraphQL sensitive fields (hashes, tokens)",    "POST /graphql"),
    ("V44", "API & GraphQL",    "CORS misconfig - reflected origin + credentials", "GET /cors"),
    ("V45", "Business Logic",   "Client-side price tampering",                  "POST /checkout"),
    ("V46", "Business Logic",   "Negative quantity - credit logic abuse",       "POST /checkout"),
    ("V47", "Business Logic",   "Race condition - coupon reuse",                "POST /coupon"),
    ("V48", "Business Logic",   "Coupon code enumeration via error messages",   "POST /coupon"),
    ("V49", "Headers/CSRF",     "CSRF on funds transfer (no token)",            "POST /transfer"),
    ("V50", "Headers/CSRF",     "Cache deception - sensitive JSON on .css path","GET /account/settings.css"),
    ("V51", "Headers/CSRF",     "Missing security headers + clickjacking + banner", "global"),
]


def print_cheatsheet():
    print("=" * 78)
    print(" WebSentry Practice Target - %d planted vulnerabilities" % len(VULNS))
    print("=" * 78)
    cur = None
    for vid, cat, name, ep in VULNS:
        if cat != cur:
            cur = cat
            print("\n[%s]" % cat)
        print("  %-4s %-46s %s" % (vid, name, ep))
    print("\nFull PoC payloads: answer-key.md | Methodology: pentest-guide.md")
    print("=" * 78)


# ------------------------------------------------------------ xml / xxe
def read_uri(uri):
    try:
        if uri.startswith("file://"):
            path = uri[len("file://"):]
            with open(path, "r", errors="replace") as f:
                return f.read(20000)
        if uri.startswith("http://") or uri.startswith("https://"):
            with urllib.request.urlopen(uri, timeout=5) as r:
                return r.read(20000).decode("utf-8", "replace")
        with open(uri, "r", errors="replace") as f:
            return f.read(20000)
    except Exception as e:
        return "[entity resolution failed: %s]" % e


def parse_xml_with_entities(raw):
    """Deliberately naive XML parser: resolves SYSTEM entities (V05)."""
    entities = {}
    for m in re.finditer(
            r'<!ENTITY\s+([A-Za-z_][\w.-]*)\s+(?:SYSTEM\s+)?["\']([^"\']+)['"']\s*>',
            raw):
        entities[m.group(1)] = m.group(2)
    text = raw
    for name, uri in entities.items():
        text = text.replace("&" + name + ";", read_uri(uri))
    m = re.search(
        r"<(?:[\w.-]+:)?(?:content|message|data|note)[^>]*>(.*?)"
        r"</(?:[\w.-]+:)?(?:content|message|data|note)>", text, re.S)
    extracted = m.group(1) if m else None
    return extracted, list(entities.keys())


# ------------------------------------------------------------- jwt utils
def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwt_sign(payload):
    header = {"alg": "HS256", "typ": "JWT"}
    h = b64u(json.dumps(header, separators=(",", ":")).encode())
    p = b64u(json.dumps(payload, separators=(",", ":")).encode())
    sig = b64u(hmac.new(JWT_SECRET.encode(), (h + "." + p).encode(),
                        hashlib.sha256).digest())
    return h + "." + p + "." + sig


def jwt_verify(token):
    try:
        h, p, s = token.split(".")
        header = json.loads(b64u_dec(h))
        payload = json.loads(b64u_dec(p))
        if header.get("alg") == "none":          # V23
            return payload, "alg=none accepted WITHOUT signature verification"
        expected = b64u(hmac.new(JWT_SECRET.encode(), (h + "." + p).encode(),
                                 hashlib.sha256).digest())
        if hmac.compare_digest(expected, s):
            return payload, "valid HS256 signature"
        return None, "invalid signature"
    except Exception as e:
        return None, "malformed token: %s" % e


# -------------------------------------------------------- form utilities
def parse_multipart(body, ctype):
    m = re.search(r'boundary=(?:"([^"]+)"|([^;]+))', ctype)
    if not m:
        return {}, {}
    boundary = (m.group(1) or m.group(2)).strip().encode()
    fields, files = {}, {}
    for part in body.split(b"--" + boundary):
        if b"\r\n\r\n" not in part:
            continue
        head, _, data = part.partition(b"\r\n\r\n")
        data = data.rsplit(b"\r\n", 1)[0]
        hm = re.search(rb'name="([^"]+)"', head)
        if not hm:
            continue
        name = hm.group(1).decode()
        fm = re.search(rb'filename="([^"]*)"', head)
        if fm:
            files[name] = {"filename": fm.group(1).decode(), "data": data}
        else:
            fields[name] = data.decode("utf-8", "replace")
    return fields, files


# ================================================================= handler
class LabHandler(BaseHTTPRequestHandler):
    server_version = "WebSentry-Lab/1.0"     # V51: verbose banner
    sys_version = ""

    def log_message(self, fmt, *args):
        sys.stdout.write("[%s] %s\n" % (self.log_date_time_string(),
                                        fmt % args))

    # -------------------------------------------------- response helpers
    def send_html(self, body, status=200, headers=None):
        data = body.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        # NOTE: deliberately NO CSP / HSTS / X-Frame-Options / XCTO (V51)
        for k, v in (headers or []):
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(data)
        except BrokenPipeError:
            pass

    def send_json(self, obj, status=200, headers=None):
        data = json.dumps(obj, indent=2, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or []):
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(data)
        except BrokenPipeError:
            pass

    def redirect(self, target, extra=None):
        self.send_response(302)
        self.send_header("Location", target)   # raw value -> V16 / V17
        for k, v in (extra or []):
            self.send_header(k, v)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def cookies(self):
        out = {}
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def page(self, title, body):
        return """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta name="generator" content="SentryShop %s">
<title>%s - %s</title>
<style>
body{font-family:monospace;margin:0;background:#101418;color:#cfd8dc}
header{background:#1b2129;padding:14px 24px;border-bottom:1px solid #2c3540}
h1{margin:0;font-size:20px;color:#7fd0ff}
main{padding:20px 24px;max-width:900px}
a{color:#7fd0ff}
form{background:#161c22;border:1px solid #2c3540;padding:14px;margin:10px 0}
input,select,textarea,button{font-family:monospace;background:#0d1117;color:#cfd8dc;
border:1px solid #2c3540;padding:6px;margin:4px 0}
table{border-collapse:collapse;margin:10px 0}
td,th{border:1px solid #2c3540;padding:6px 12px}
pre{background:#0d1117;border:1px solid #2c3540;padding:10px;overflow:auto}
footer{padding:14px 24px;color:#5f6b76;font-size:12px}
</style></head><body>
<header><h1>%s</h1></header><main>
%s
</main>
<footer>%s v%s - authorized lab build</footer>
<!-- FIXME: disable debug and backup endpoints before production release -->
</body></html>""" % (APP_VERSION, title, APP_NAME, APP_NAME, body, APP_NAME,
                     APP_VERSION)

    def read_body(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(length) if length else b""

    def form_params(self, body):
        parsed = urllib.parse.parse_qs(body.decode("utf-8", "replace"),
                                       keep_blank_values=True)
        return {k: v[0] for k, v in parsed.items()}

    def q1(self, qs, key, default=""):
        vals = qs.get(key)
        return vals[0] if vals else default

    # --------------------------------------------------------- dispatch
    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _dispatch(self, method):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        try:
            handled = self.route(method, path, qs)
        except BrokenPipeError:
            return
        except Exception:
            self.send_html("<h2>500 Internal Server Error</h2>", 500)
            return
        if not handled:
            self.send_html(self.page("404",
                            "<h2>404 Not Found</h2><p>No route: %s</p>"
                            % path), 404)

    # ----------------------------------------------------------- routes
    def route(self, method, path, qs):
        if method == "GET":
            return self.route_get(path, qs)
        return self.route_post(path, qs)

    # ----- GET -----
    def route_get(self, path, qs):
        if path == "/":
            return self.h_index()
        if path == "/login":
            return self.h_login_form()
        if path == "/logout":
            return self.h_logout()
        if path == "/dashboard":
            return self.h_dashboard()
        if path == "/search":
            return self.h_search(qs)
        if path == "/products":
            return self.h_products(qs)
        if path == "/comments":
            return self.h_comments()
        if path == "/card":
            return self.h_card(qs)
        if path == "/dom":
            return self.h_dom()
        if path == "/ping":
            return self.h_ping_form()
        if path == "/view":
            return self.h_view(qs)
        if path == "/download":
            return self.h_download(qs)
        if path == "/fetch":
            return self.h_fetch_form()
        if path == "/fetch-run":
            return self.h_fetch(qs)
        if path == "/redirect":
            return self.h_redirect(qs)
        if path == "/jump":
            return self.h_jump(qs)
        if path == "/profile":
            return self.h_profile(qs)
        if path == "/admin":
            return self.h_admin()
        if path == "/admin-internal":
            return self.h_admin_internal()
        if path == "/upload":
            return self.h_upload_form()
        if path == "/files/" or path == "/files":
            return self.h_files_list()
        if path.startswith("/files/"):
            return self.h_files_serve(path[len("/files/"):])
        if path == "/xml":
            return self.h_xml_form()
        if path == "/deserialize":
            return self.h_deser_form()
        if path == "/ssti":
            return self.h_ssti(qs)
        if path == "/api/users":
            return self.h_api_users()
        if path == "/cors":
            return self.h_cors()
        if path == "/reset":
            return self.h_reset_form()
        if path == "/reset/confirm":
            return self.h_reset_confirm(qs)
        if path == "/transfer":
            return self.h_transfer_form()
        if path == "/checkout":
            return self.h_checkout_form()
        if path == "/coupon":
            return self.h_coupon_form()
        if path == "/jwt":
            return self.h_jwt_info()
        if path == "/jwt/login":
            return self.h_jwt_login(qs)
        if path == "/debug":
            return self.h_debug()
        if path == "/error":
            return self.h_error(qs)
        if path == "/headers":
            return self.h_headers()
        if path == "/account/settings.css":
            return self.h_cache_deception()
        if path == "/robots.txt":
            return self.h_robots()
        if path == "/.env":
            return self.h_env_file()
        if path == "/.git/config":
            return self.h_git_config()
        if path == "/.git/HEAD":
            return self.h_git_head()
        if path == "/backup.sql":
            return self.h_backup_sql()
        return False

    # ----- POST -----
    def route_post(self, path, qs):
        body = self.read_body()
        ctype = self.headers.get("Content-Type", "")
        if "multipart/form-data" in ctype:
            fields, files = parse_multipart(body, ctype)
        else:
            fields, files = self.form_params(body), {}

        if path == "/login":
            return self.h_login_post(fields)
        if path == "/comments":
            return self.h_comments_post(fields)
        if path == "/ping":
            return self.h_ping_post(fields)
        if path == "/upload":
            return self.h_upload_post(fields, files)
        if path == "/xml":
            return self.h_xml_post(body)
        if path == "/deserialize":
            return self.h_deser_post(fields)
        if path == "/api/user/update":
            return self.h_api_update(body)
        if path == "/graphql":
            return self.h_graphql(body)
        if path == "/reset":
            return self.h_reset_post(fields)
        if path == "/reset/confirm":
            return self.h_reset_change(fields)
        if path == "/transfer":
            return self.h_transfer_post(fields)
        if path == "/checkout":
            return self.h_checkout_post(fields)
        if path == "/coupon":
            return self.h_coupon_post(fields)
        if path == "/jwt/verify":
            return self.h_jwt_verify(body)
        return False

    # ==================================================== GET handlers
    def h_index(self):
        body = """
<p>Welcome to <b>%s</b> - the internal shop &amp; tools portal.
Browse the features below.</p>
<table>
<tr><th>Feature</th><th>Link</th></tr>
<tr><td>Search</td><td><a href="/search?q=laptop">/search</a></td></tr>
<tr><td>Product catalog</td><td><a href="/products?q=laptop">/products</a></td></tr>
<tr><td>Comments</td><td><a href="/comments">/comments</a></td></tr>
<tr><td>Card widget</td><td><a href="/card?title=Hello&amp;body=World">/card</a></td></tr>
<tr><td>Profile page</td><td><a href="/profile?id=1">/profile</a></td></tr>
<tr><td>Ping tool</td><td><a href="/ping">/ping</a></td></tr>
<tr><td>Page viewer</td><td><a href="/view?page=about.txt">/view</a></td></tr>
<tr><td>Downloads</td><td><a href="/download?file=report.txt">/download</a></td></tr>
<tr><td>URL fetcher</td><td><a href="/fetch-run?url=http://example.com">/fetch-run</a></td></tr>
<tr><td>File upload</td><td><a href="/upload">/upload</a></td></tr>
<tr><td>Uploaded files</td><td><a href="/files/">/files/</a></td></tr>
<tr><td>XML API</td><td><a href="/xml">/xml</a></td></tr>
<tr><td>Deserialize service</td><td><a href="/deserialize">/deserialize</a></td></tr>
<tr><td>Money transfer</td><td><a href="/transfer">/transfer</a></td></tr>
<tr><td>Checkout</td><td><a href="/checkout">/checkout</a></td></tr>
<tr><td>Coupons</td><td><a href="/coupon">/coupon</a></td></tr>
<tr><td>JWT API</td><td><a href="/jwt">/jwt</a></td></tr>
<tr><td>Password reset</td><td><a href="/reset">/reset</a></td></tr>
<tr><td>Diagnostics</td><td><a href="/headers">/headers</a></td></tr>
<tr><td>Login</td><td><a href="/login">/login</a></td></tr>
</table>
<!-- TODO(v1.1): retire legacy backup.sql dump before prod cutover -->
""" % APP_NAME
        self.send_html(self.page("Home", body))

    def h_login_form(self):
        body = """<h2>Login</h2>
<form method="POST" action="/login">
<label>Username</label><br><input name="username"><br>
<label>Password</label><br><input name="password" type="password"><br>
<button>Login</button>
</form>
<p>Default demo accounts exist for the shop staff.</p>"""
        self.send_html(self.page("Login", body))

    def h_login_post(self, f):
        u = f.get("username", "")
        p = f.get("password", "")
        # V01: string-formatted SQL -> auth bypass via ' OR 1=1-- etc.
        query = ("SELECT id, username, role, email FROM users "
                 "WHERE username='%s' AND password='%s'" % (u, p))
        try:
            with DB_LOCK:
                rows = DB.execute(query).fetchall()
        except Exception as e:
            self.send_html(self.page("Login error",
                            "<h2>SQL error</h2><pre>%s</pre>" % e))
            return True
        if rows:
            row = rows[0]
            incoming = self.cookies().get("session")
            if incoming:
                token = incoming          # V21: session fixation
            else:
                token = base64.urlsafe_b64encode(
                    ("%s:%s" % (row[1], row[2])).encode()).decode()  # V20
            with SESSION_LOCK:
                SESSIONS[token] = row[1]
            # V22: no HttpOnly / Secure / SameSite attributes
            self.redirect("/dashboard",
                          [("Set-Cookie", "session=%s; Path=/" % token)])
            return True
        # V19: no rate limiting, no lockout, generic-ish message
        self.send_html(self.page("Login failed",
                        "<h2>Invalid username or password</h2>"
                        '<p><a href="/login">Try again</a></p>'), 401)

    def h_logout(self):
        token = self.cookies().get("session", "")
        with SESSION_LOCK:
            SESSIONS.pop(token, None)
        self.redirect("/", [("Set-Cookie", "session=; Path=/; Max-Age=0")])

    def h_dashboard(self):
        token = self.cookies().get("session", "")
        if not token:
            self.send_html(self.page("Dashboard",
                            "<h2>Please <a href='/login'>login</a></h2>"))
            return True
        try:
            decoded = base64.urlsafe_b64decode(token).decode("utf-8", "replace")
            user, role = decoded.split(":", 1)
        except Exception:
            user, role = "?", "?"
        # V20: decoded token is trusted blindly - forge "admin:admin"
        api_key = CONFIG["SECRET_KEY"] if role == "admin" else api_key_for(user)
        body = """<h2>Dashboard</h2>
<table>
<tr><th>User</th><td>%s</td></tr>
<tr><th>Role</th><td>%s</td></tr>
<tr><th>Store credit</th><td>$%.2f</td></tr>
<tr><th>API key</th><td><code>%s</code></td></tr>
<tr><th>Session token</th><td><code id="tok">%s</code></td></tr>
</table>
<p>Links: <a href="/transfer">transfer</a> |
<a href="/checkout">checkout</a> | <a href="/coupon">coupons</a></p>
<script>document.write("Read by JS: " + document.cookie);</script>
""" % (user, role, BALANCE["credit"], api_key, token)
        self.send_html(self.page("Dashboard", body))

    def h_search(self, qs):
        q = self.q1(qs, "q", "")
        # V09: q reflected without any encoding
        body = """<h2>Search</h2>
<form method="GET" action="/search"><input name="q" value="%s"><button>Go</button></form>
<p>Results for: <b>%s</b></p>
<ul><li>UltraBook 14 - best laptop for work</li>
<li>Laptop Sleeve - protect your laptop</li></ul>
""" % (q, q)
        self.send_html(self.page("Search", body))

    def h_products(self, qs):
        term = self.q1(qs, "q", "")
        # V02/V03: string-formatted SQL, UNION + blind boolean possible
        query = ("SELECT id, name, price, description FROM products "
                 "WHERE name LIKE '%%%s%%' OR description LIKE '%%%s%%'"
                 % (term, term))
        rows, err = [], None
        try:
            with DB_LOCK:
                rows = DB.execute(query).fetchall()
        except Exception as e:
            err = str(e)
        html_rows = "".join(
            "<tr><td>%s</td><td>%s</td><td>$%s</td><td>%s</td></tr>"
            % (r[0], r[1], r[2], r[3]) for r in rows)
        body = """<h2>Product catalog</h2>
<form method="GET" action="/products"><input name="q" value="%s"><button>Search</button></form>
<p>%d product(s) found.</p>
<table><tr><th>ID</th><th>Name</th><th>Price</th><th>Description</th></tr>
%s</table>
%s
""" % (term, len(rows), html_rows,
       ("<pre>%s</pre>" % err) if err else "")
        self.send_html(self.page("Products", body))

    def h_comments(self):
        items = "".join(
            "<div class='comment'><b>%s</b> said: %s</div>"
            % (c["author"], c["text"]) for c in COMMENTS)   # V10: raw output
        body = """<h2>Comments</h2>
%s
<form method="POST" action="/comments">
<label>Name</label><br><input name="author"><br>
<label>Comment</label><br><textarea name="text" rows="4" cols="50"></textarea><br>
<button>Post comment</button>
</form>""" % items
        self.send_html(self.page("Comments", body))

    def h_comments_post(self, f):
        COMMENTS.append({"author": f.get("author", "anon"),
                         "text": f.get("text", "")})
        self.redirect("/comments")

    def h_card(self, qs):
        title = self.q1(qs, "title", "Sample card")
        content = self.q1(qs, "body", "This is a reusable card widget.")
        # V08: title/body embedded raw into markup -> HTML injection
        body = """<h2>Card widget</h2>
<div class="card" style="border:1px solid #2c3540;padding:12px">
<h3>%s</h3>
<p>%s</p>
</div>
<p><a href="/card?title=My+Title&amp;body=My+text">&laquo; edit this card</a></p>
""" % (title, content)
        self.send_html(self.page("Card", body))

    def h_dom(self):
        # V11 + V12: DOM XSS sinks (innerHTML with query/hash input)
        body = """<h2>Personalized greeting (client-side)</h2>
<p id="out"></p>
<p id="hash"></p>
<form onsubmit="return false">
<input id="qin" oninput="location.search='?q='+this.value" placeholder="type your name">
</form>
<script>
var params = new URLSearchParams(location.search);
var q = params.get('q');
document.getElementById('out').innerHTML = q ? ('Hello ' + q + '!') : 'Hello guest!';
if (location.hash.length > 1) {
  document.getElementById('hash').innerHTML = 'Note: ' + location.hash.slice(1);
}
</script>"""
        self.send_html(self.page("Greeting", body))

    def h_ping_form(self):
        body = """<h2>Network diagnostics - ping a host</h2>
<form method="POST" action="/ping">
<label>Host</label><br><input name="host" value="127.0.0.1"><br>
<button>Ping</button>
</form>
<p>Runs <code>ping</code> on the server to check reachability.</p>"""
        self.send_html(self.page("Ping", body))

    def h_ping_post(self, f):
        host = f.get("host", "")
        # V04: host concatenated into a shell command
        if os.name == "nt":
            cmd = "ping -n 2 " + host
        else:
            cmd = "ping -c 2 -W 2 " + host
        try:
            proc = subprocess.run(cmd, shell=True, capture_output=True,
                                  text=True, timeout=8)
            out = proc.stdout + "\n" + proc.stderr
        except Exception as e:
            out = "command failed: %s" % e
        body = """<h2>Ping result</h2>
<form method="POST" action="/ping"><input name="host" value="%s"><button>Ping</button></form>
<pre>%s</pre>""" % (host, out.replace("<", "&lt;"))
        self.send_html(self.page("Ping result", body))

    def h_view(self, qs):
        page_name = self.q1(qs, "page", "about.txt")
        if page_name.lower().startswith("http"):
            self.send_html(self.page("Blocked",
                            "<h2>Remote pages are not allowed</h2>"), 400)
            return True
        # V32: no traversal protection at all
        fp = os.path.join(PAGES_DIR, page_name)
        try:
            with open(fp, "r", errors="replace") as f:
                content = f.read()
        except Exception as e:
            self.send_html(self.page("Page error",
                            "<h2>Could not load page</h2><pre>%s</pre>" % e),
                           500)
            return True
        body = """<h2>Content page</h2>
<p><a href="/view?page=about.txt">about</a> |
<a href="/view?page=contact.txt">contact</a> |
<a href="/view?page=team.txt">team</a></p>
<pre>%s</pre>""" % content
        self.send_html(self.page("Page", body))

    def h_download(self, qs):
        fname = self.q1(qs, "file", "report.txt")
        # V31: path traversal - no sanitization, no normalization
        fp = os.path.join(DOWNLOAD_DIR, fname)
        try:
            with open(fp, "rb") as f:
                data = f.read()
        except Exception as e:
            self.send_html(self.page("Download error",
                            "<h2>Download failed</h2><pre>%s</pre>" % e), 500)
            return True
        ext = os.path.splitext(fname)[1].lower()
        self.send_response(200)
        self.send_header("Content-Type", CTYPES.get(ext,
                         "application/octet-stream"))
        self.send_header("Content-Disposition",
                         "attachment; filename=%s"
                         % os.path.basename(fname))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def h_fetch_form(self):
        body = """<h2>URL fetcher</h2>
<form method="GET" action="/fetch-run">
<label>URL</label><br><input name="url" value="http://example.com"><br>
<button>Fetch</button>
</form>
<p>Server-side fetch used for link previews.</p>"""
        self.send_html(self.page("Fetcher", body))

    def h_fetch(self, qs):
        url = self.q1(qs, "url", "")
        try:
            with urllib.request.urlopen(url, timeout=6) as r:  # V14 + V15
                content = r.read(20000).decode("utf-8", "replace")
                note = "fetched %d bytes" % len(content)
        except Exception as e:
            content, note = "", "fetch failed: %s" % e
        body = """<h2>URL fetcher result</h2>
<form method="GET" action="/fetch-run"><input name="url" value="%s"><button>Fetch</button></form>
<p>%s</p>
<pre>%s</pre>""" % (url, note, content.replace("<", "&lt;"))
        self.send_html(self.page("Fetcher result", body))

    def h_redirect(self, qs):
        to = self.q1(qs, "to", "/dashboard")
        self.redirect(to)      # V16: no destination validation

    def h_jump(self, qs):
        nxt = self.q1(qs, "next", "/dashboard")
        # V17: next goes straight into the Location header -> CRLF
        self.redirect(nxt)

    def h_profile(self, qs):
        try:
            uid = int(self.q1(qs, "id", "1"))
        except ValueError:
            uid = 1
        with DB_LOCK:
            row = DB.execute("SELECT id, username, email, ssn, role "
                             "FROM users WHERE id=?", (uid,)).fetchone()
        if not row:
            self.send_html(self.page("Profile", "<h2>User not found</h2>"), 404)
            return True
        # V28: no session check at all -> IDOR
        body = """<h2>Profile #%d</h2>
<table>
<tr><th>Username</th><td>%s</td></tr>
<tr><th>Email</th><td>%s</td></tr>
<tr><th>SSN</th><td>%s</td></tr>
<tr><th>Role</th><td>%s</td></tr>
</table>
<p><a href="/profile?id=1">user 1</a> |
<a href="/profile?id=2">user 2</a> |
<a href="/profile?id=3">user 3</a></p>""" % (row[0], row[1], row[2], row[3],
                                             row[4])
        self.send_html(self.page("Profile", body))

    def h_admin(self):
        if self.cookies().get("is_admin") != "1":   # V27: cookie gate
            self.send_html(self.page("Admin",
                            "<h2>403 Forbidden</h2>"
                            "<p>Administrator cookie required.</p>"), 403)
            return True
        with DB_LOCK:
            rows = DB.execute("SELECT id, username, role, email FROM users "
                              "ORDER BY id").fetchall()
        trs = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                      % r for r in rows)
        body = """<h2>ADMIN PANEL</h2>
<table><tr><th>ID</th><th>User</th><th>Role</th><th>Email</th></tr>%s</table>
<p>Internal admin token: <code>%s</code></p>
""" % (trs, CONFIG["SECRET_KEY"])
        self.send_html(self.page("Admin", body))

    def h_admin_internal(self):
        # V29: internal service endpoint, never linked, no auth
        self.send_json({
            "service": "internal-admin",
            "flag": "FLAG{ssrf_reached_internal_admin}",
            "internal_api_token": "svc-tok-77f2b1c9",
            "note": "this endpoint must never be reachable from outside"
        })

    def h_upload_form(self):
        body = """<h2>Upload a file</h2>
<form method="POST" action="/upload" enctype="multipart/form-data">
<input type="file" name="file"><br>
<button>Upload</button>
</form>
<p>Accepted: any file. View uploads at <a href="/files/">/files/</a>.</p>"""
        self.send_html(self.page("Upload", body))

    def h_upload_post(self, fields, files):
        # V33: no extension, size, content or type validation
        if "file" in files and files["file"]["filename"]:
            fname = os.path.basename(files["file"]["filename"])
            data = files["file"]["data"]
        else:
            fname = os.path.basename(fields.get("filename", "upload.txt"))
            data = fields.get("content", "").encode()
        if not fname:
            fname = "upload.txt"
        with open(os.path.join(UPLOAD_DIR, fname), "wb") as f:
            f.write(data)
        body = """<h2>Upload complete</h2>
<p>Saved <code>%s</code> (%d bytes).</p>
<p><a href="/files/">View uploads</a></p>""" % (fname, len(data))
        self.send_html(self.page("Upload", body))

    def h_files_list(self):
        rows = []
        for name in sorted(os.listdir(UPLOAD_DIR)):
            fp = os.path.join(UPLOAD_DIR, name)
            if os.path.isfile(fp):
                rows.append("<tr><td><a href='/files/%s'>%s</a></td><td>%d B"
                            "</td></tr>" % (name, name, os.path.getsize(fp)))
        body = """<h2>Uploaded files</h2>
<table><tr><th>Name</th><th>Size</th></tr>%s</table>""" % "".join(rows)
        self.send_html(self.page("Files", body))

    def h_files_serve(self, name):
        fp = os.path.join(UPLOAD_DIR, name)
        try:
            with open(fp, "rb") as f:
                data = f.read()
        except Exception:
            self.send_html(self.page("404", "<h2>File not found</h2>"), 404)
            return True
        ext = os.path.splitext(name)[1].lower()
        # note: .svg served as image/svg+xml, .html as text/html -> V13
        self.send_response(200)
        self.send_header("Content-Type", CTYPES.get(ext,
                         "application/octet-stream"))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def h_xml_form(self):
        body = """<h2>XML import API</h2>
<p>POST an XML document. Entities from the internal DTD are supported.</p>
<form method="POST" action="/xml">
<textarea name="xml" rows="8" cols="70">&lt;?xml version="1.0"?&gt;
&lt;note&gt;&lt;content&gt;Hello from XML&lt;/content&gt;&lt;/note&gt;</textarea><br>
<button>Submit XML</button>
</form>"""
        self.send_html(self.page("XML API", body))

    def h_xml_post(self, raw_body):
        try:
            text = raw_body.decode("utf-8", "replace")
        except Exception:
            text = ""
        extracted, used = parse_xml_with_entities(text)
        body = """<h2>XML parsed</h2>
<p>Entities resolved: <code>%s</code></p>
<p>Extracted content:</p>
<pre>%s</pre>""" % (", ".join(used) or "none",
                    (extracted or "(no <content> element found)"))
        self.send_html(self.page("XML API", body))

    def h_deser_form(self):
        body = """<h2>Session cache service</h2>
<p>POST a base64-encoded pickled Python object; it is restored server-side
and echoed back.</p>
<form method="POST" action="/deserialize">
<textarea name="data" rows="6" cols="70">gASVAAAAAAAAAACMA2V5c5SAn</textarea><br>
<button>Restore object</button>
</form>"""
        self.send_html(self.page("Deserialize", body))

    def h_deser_post(self, f):
        data = f.get("data", "")
        try:
            obj = pickle.loads(base64.b64decode(data))   # V07: pickle.loads
            result = "restored object: %r" % obj
        except Exception as e:
            result = "restore failed: %s" % e
        self.send_html(self.page("Deserialize",
                        "<h2>Result</h2><pre>%s</pre>" % result))

    def h_ssti(self, qs):
        name = self.q1(qs, "name", "guest")
        # V06: user input becomes part of the template string itself
        try:
            rendered = ("Hello " + name + "!").format(CONFIG=SSTI_CONFIG)
        except Exception as e:
            rendered = "template render error: %s" % e
        body = """<h2>Templated welcome</h2>
<form method="GET" action="/ssti"><input name="name" value="%s"><button>Render</button></form>
<h3>%s</h3>""" % (name, rendered)
        self.send_html(self.page("Welcome", body))

    def h_api_users(self):
        # V41: full user dump incl. encoded passwords and API keys, no auth
        with DB_LOCK:
            rows = DB.execute("SELECT id, username, password, role, email, "
                              "ssn FROM users").fetchall()
        users = []
        for r in rows:
            users.append({
                "id": r[0], "username": r[1],
                "password_base64": base64.b64encode(
                    r[2].encode()).decode(),
                "role": r[3], "email": r[4], "ssn": r[5],
                "api_key": api_key_for(r[1]),
            })
        self.send_json({"users": users})

    def h_api_update(self, raw_body):
        try:
            data = json.loads(raw_body.decode("utf-8", "replace"))
        except Exception:
            self.send_json({"error": "invalid JSON body"}, 400)
            return True
        username = data.get("username")
        if not username:
            self.send_json({"error": "username is required"}, 400)
            return True
        with DB_LOCK:
            row = DB.execute("SELECT id FROM users WHERE username=?",
                             (username,)).fetchone()
            if not row:
                self.send_json({"error": "unknown user"}, 404)
                return True
            # V30: any provided column is written, including 'role'
            for col in ("password", "role", "email", "ssn"):
                if col in data:
                    DB.execute("UPDATE users SET %s=? WHERE username=?"
                               % col, (data[col], username))
            updated = DB.execute("SELECT id, username, role, email FROM users "
                                 "WHERE username=?", (username,)).fetchone()
        self.send_json({"updated": {"id": updated[0], "username": updated[1],
                                    "role": updated[2], "email": updated[3]}})

    def h_graphql(self, raw_body):
        try:
            data = json.loads(raw_body.decode("utf-8", "replace"))
            query = data.get("query", "")
        except Exception:
            query = ""
        if "__schema" in query or "introspection" in query.lower():
            # V42: full introspection, incl. secret types/fields
            self.send_json({"data": {"__schema": {"types": [
                {"name": "User", "fields": [
                    {"name": "id"}, {"name": "username"}, {"name": "email"},
                    {"name": "passwordHash"}, {"name": "apiTokens"},
                    {"name": "ssn"}]},
                {"name": "Settings", "fields": [
                    {"name": "siteName"}, {"name": "smtpPassword"},
                    {"name": "jwtSecret"}]},
                {"name": "Secret", "fields": [
                    {"name": "secretApiKey"},
                    {"name": "internalServiceToken"}]},
            ]}}})
            return True
        if re.search(r"\buser\b", query, re.I):
            # V43: sensitive fields returned by normal queries
            self.send_json({"data": {"user": {
                "id": 1, "username": "admin",
                "email": "admin@lab.local",
                "passwordHash": "$2y$10$ZtJ0cQ0KqLvCmXj9Wn3hY.dummyhashvalue",
                "apiTokens": ["tok_live_9f27ab", "tok_live_31beef"],
                "ssn": "123-45-6789"}}})
            return True
        if re.search(r"\bsettings\b", query, re.I):
            self.send_json({"data": {"settings": {
                "siteName": APP_NAME,
                "smtpPassword": CONFIG["SMTP_PASSWORD"],
                "jwtSecret": JWT_SECRET}}})
            return True
        self.send_json({"errors": [{"message": "Cannot query that field"}]})

    def h_cors(self):
        origin = self.headers.get("Origin", "*")
        # V44: any origin reflected with credentials allowed
        headers = [
            ("Access-Control-Allow-Origin", origin),
            ("Access-Control-Allow-Credentials", "true"),
            ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
            ("Access-Control-Allow-Headers", "Content-Type"),
        ]
        self.send_json({
            "user": "admin",
            "sessionToken": "sess_9f27ab_live",
            "apiKey": CONFIG["SECRET_KEY"],
        }, headers=headers)

    def h_reset_form(self):
        body = """<h2>Password reset</h2>
<form method="POST" action="/reset">
<label>Account email</label><br><input name="email"><br>
<button>Send reset link</button>
</form>"""
        self.send_html(self.page("Reset", body))

    def h_reset_post(self, f):
        email = f.get("email", "")
        # V25: token = md5(email + current date) -> fully predictable
        token = hashlib.md5(
            (email + datetime.now().strftime("%Y%m%d")).encode()).hexdigest()
        RESET_TOKENS[token] = email
        host = self.headers.get("Host", "localhost:8080")   # V26: Host header
        link = "http://%s/reset/confirm?token=%s" % (host, token)
        body = """<h2>Reset link generated</h2>
<p>If this were production an email would be sent. Simulated preview:</p>
<pre>To: %s
Subject: Reset your password
Link: %s</pre>
<p><i>Debug preview only - never shown in real mails.</i></p>""" % (email, link)
        self.send_html(self.page("Reset", body))

    def h_reset_confirm(self, qs):
        token = self.q1(qs, "token", "")
        email = RESET_TOKENS.get(token)
        if not email:
            self.send_html(self.page("Reset",
                            "<h2>Invalid or expired token</h2>"), 400)
            return True
        body = """<h2>Choose a new password</h2>
<p>Account: %s</p>
<form method="POST" action="/reset/confirm">
<input type="hidden" name="token" value="%s">
<label>New password</label><br><input name="password" type="password"><br>
<button>Set password</button>
</form>""" % (email, token)
        self.send_html(self.page("Reset", body))

    def h_reset_change(self, f):
        token = f.get("token", "")
        email = RESET_TOKENS.get(token)
        if not email:
            self.send_html(self.page("Reset",
                            "<h2>Invalid token</h2>"), 400)
            return True
        pw = f.get("password", "")
        with DB_LOCK:
            DB.execute("UPDATE users SET password=? WHERE email=?",
                       (pw, email))
        self.send_html(self.page("Reset",
                        "<h2>Password updated for %s</h2>" % email))

    def h_transfer_form(self):
        body = """<h2>Transfer money</h2>
<form method="POST" action="/transfer">
<label>To</label><br><input name="to"><br>
<label>Amount</label><br><input name="amount" value="10"><br>
<button>Transfer</button>
</form>
<!-- TODO: add CSRF token to transfer form -->
"""
        self.send_html(self.page("Transfer", body))

    def h_transfer_post(self, f):
        # V49: state change without any CSRF token
        to = f.get("to", "?")
        amount = f.get("amount", "0")
        BALANCE["credit"] = BALANCE["credit"]
        self.send_html(self.page("Transfer",
                        "<h2>Transfer executed</h2>"
                        "<p>Sent %s to %s.</p>" % (amount, to)))

    def h_checkout_form(self):
        body = """<h2>Checkout</h2>
<form method="POST" action="/checkout">
<label>Item</label><br>
<select name="item">
<option>UltraBook 14</option><option>Gaming Mouse</option>
<option>USB-C Dock</option><option>4K Monitor</option>
</select><br>
<label>Price (pre-filled by client)</label><br>
<input name="price" value="999.99"><br>
<label>Quantity</label><br>
<input type="number" name="quantity" value="1" min="1"><br>
<button>Place order</button>
</form>
<p>Store credit: $%.2f</p>""" % BALANCE["credit"]
        self.send_html(self.page("Checkout", body))

    def h_checkout_post(self, f):
        try:
            price = float(f.get("price", "0"))
            qty = int(f.get("quantity", "1"))
        except ValueError:
            self.send_html(self.page("Checkout",
                            "<h2>Bad price/quantity</h2>"), 400)
            return True
        total = price * qty
        if total < 0:
            # V46: negative totals turn into store credit
            BALANCE["credit"] += abs(total)
            msg = ("Order accepted! Negative total detected - store credit "
                   "of $%.2f has been added. New credit: $%.2f"
                   % (abs(total), BALANCE["credit"]))
        else:
            msg = "Order confirmed - charged $%.2f (%s x %d)" % (
                total, f.get("item", "?"), qty)
        body = "<h2>Checkout result</h2><p>%s</p><p>Server trusts the " \
               "client-sent price field.</p>" % msg
        self.send_html(self.page("Checkout", body))

    def h_coupon_form(self):
        body = """<h2>Coupon</h2>
<form method="POST" action="/coupon">
<label>Code</label><br><input name="code"><br>
<button>Apply</button>
</form>
<p>Store credit: $%.2f</p>""" % BALANCE["credit"]
        self.send_html(self.page("Coupon", body))

    def h_coupon_post(self, f):
        code = f.get("code", "").strip().upper()
        if code in COUPONS:
            c = COUPONS[code]
            if not c["used"]:
                # V47: check-then-act with no lock -> parallel requests all pass
                c["used"] = True
                BALANCE["credit"] += c["value"]
                msg = "Coupon applied: $%.2f credited. New credit: $%.2f" % (
                    c["value"], BALANCE["credit"])
            else:
                msg = "Coupon already used"    # V48: valid-code oracle
        else:
            msg = "Invalid coupon code"        # V48: invalid-code oracle
        self.send_html(self.page("Coupon",
                        "<h2>Coupon result</h2><p>%s</p>" % msg))

    def h_jwt_info(self):
        body = """<h2>JWT API</h2>
<p>Issue a token: <a href="/jwt/login?user=admin&amp;role=user">/jwt/login?user=admin&amp;role=user</a></p>
<p>Verify a token: <code>POST /jwt/verify</code> with JSON
<code>{"token": "..."}</code></p>
<form onsubmit="return false">
<label>Verify a token</label><br>
<textarea id="tok" rows="4" cols="70"></textarea><br>
<button onclick="verify()">Verify</button>
</form>
<pre id="out"></pre>
<script>
async function verify(){
  const t = document.getElementById('tok').value.trim();
  const r = await fetch('/jwt/verify', {method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({token: t})});
  document.getElementById('out').textContent = await r.text();
}
</script>"""
        self.send_html(self.page("JWT", body))

    def h_jwt_login(self, qs):
        user = self.q1(qs, "user", "admin")
        role = self.q1(qs, "role", "user")
        token = jwt_sign({"user": user, "role": role,
                          "iat": int(datetime.now().timestamp())})
        self.send_json({"token": token,
                        "hint": "HS256 signed. Verify at POST /jwt/verify."})

    def h_jwt_verify(self, raw_body):
        try:
            data = json.loads(raw_body.decode("utf-8", "replace"))
            token = data.get("token", "")
        except Exception:
            token = ""
        claims, note = jwt_verify(token)
        if claims is None:
            self.send_json({"valid": False, "note": note})
        else:
            self.send_json({"valid": True, "claims": claims, "note": note})

    def h_debug(self):
        # V39: full config + environment exposure
        info = dict(CONFIG)
        info["python"] = sys.version.split()[0]
        info["server_software"] = "WebSentry-Lab/1.0"
        info["env_subset"] = {k: os.environ.get(k, "")
                              for k in ("PATH", "HOME", "USER", "LANG", "PWD")}
        info["routes"] = sorted({v[3] for v in VULNS})
        self.send_json({"debug": True, **info})

    def h_error(self, qs):
        code = self.q1(qs, "code", "500")
        try:
            if code == "500":
                raise ZeroDivisionError(
                    "division by zero in billing_module.calculate_total()")
            elif code == "sql":
                with DB_LOCK:
                    DB.execute("SELECT * FROM table_that_does_not_exist")
            else:
                raise ValueError("Unknown error code: %s" % code)
        except Exception:
            # V40: full traceback rendered to the user
            tb = traceback.format_exc()
            self.send_html(self.page("Error",
                            "<h2>Application error</h2><pre>%s</pre>" % tb),
                           500)

    def h_headers(self):
        rows = "".join("<tr><td>%s</td><td>%s</td></tr>" % (
            k, v.replace("<", "&lt;"))
            for k, v in self.headers.items())
        body = """<h2>Request diagnostics</h2>
<table><tr><th>Header</th><th>Value</th></tr>%s</table>""" % rows
        self.send_html(self.page("Headers", body))

    def h_cache_deception(self):
        # V50: sensitive JSON on a .css path (cacheable static-asset pattern)
        self.send_json({
            "username": "admin",
            "email": "admin@lab.local",
            "apiKey": CONFIG["SECRET_KEY"],
            "note": "sensitive endpoint disguised as a static .css asset"
        })

    def h_robots(self):
        # V38: hidden paths disclosed
        txt = """User-agent: *
Disallow: /admin
Disallow: /admin-internal
Disallow: /debug
Disallow: /backup.sql
Disallow: /.env
Disallow: /files/
Disallow: /api/users
"""
        data = txt.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def h_env_file(self):
        # V35: exposed .env
        txt = """APP_ENV=production
APP_DEBUG=true
DB_HOST=10.0.0.12
DB_USER=shopuser
DB_PASSWORD=sup3rsecret_prod
JWT_SECRET=%s
AWS_ACCESS_KEY_ID=%s
AWS_SECRET_ACCESS_KEY=%s
SMTP_HOST=smtp.lab.local
SMTP_PASSWORD=%s
""" % (JWT_SECRET, CONFIG["AWS_ACCESS_KEY_ID"],
       CONFIG["AWS_SECRET_ACCESS_KEY"], CONFIG["SMTP_PASSWORD"])
        data = txt.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def h_git_config(self):
        # V36: exposed .git directory
        txt = """[core]
\trepositoryformatversion = 0
\tfilemode = true
[remote "origin"]
\turl = https://github.com/sentryshop/sentryshop-internal.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "master"]
\tremote = origin
\tmerge = refs/heads/master
"""
        data = txt.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def h_git_head(self):
        data = b"ref: refs/heads/master\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def h_backup_sql(self):
        # V37: full DB dump with plaintext credentials
        txt = """-- SentryShop full database backup (auto-generated)
CREATE TABLE users (id INTEGER, username TEXT, password TEXT, role TEXT,
  email TEXT, ssn TEXT);
INSERT INTO users VALUES
  (1,'admin','admin123','admin','admin@lab.local','123-45-6789'),
  (2,'bob','password1','user','bob@lab.local','987-65-4321'),
  (3,'eve','letmein','user','eve@lab.local','456-78-9012');
CREATE TABLE products (id INTEGER, name TEXT, price REAL, description TEXT);
"""
        data = txt.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Disposition",
                         "attachment; filename=backup.sql")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


# ================================================================== main
def main():
    ap = argparse.ArgumentParser(
        description="WebSentry Practice Target (authorized lab only)")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--cheatsheet", action="store_true",
                    help="list all planted vulnerabilities and exit")
    args = ap.parse_args()

    if args.cheatsheet:
        print_cheatsheet()
        return

    init_state()
    srv = ThreadingHTTPServer((args.host, args.port), LabHandler)
    print("=" * 70)
    print(" WebSentry Practice Target - %d planted vulnerabilities" % len(VULNS))
    print(" AUTHORIZED LAB ONLY - do not expose to any untrusted network")
    print(" Target:  http://%s:%d/" % (args.host, args.port))
    print(" Cheatsheet: python3 test_server.py --cheatsheet")
    print(" Guide: pentest-guide.md | Answers: answer-key.md")
    print(" WARNING: V04/V07 allow code execution on THIS machine")
    print("=" * 70)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] shutting down")
        srv.shutdown()


if __name__ == "__main__":
    main()
