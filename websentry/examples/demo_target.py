#!/usr/bin/env python3
"""
WebSentry demo target - deliberately vulnerable app for LOCAL testing only.

Binds to 127.0.0.1 on port 8081 by default and seeds ~18 exploitable flaws
covering the main WebSentry tool families. NEVER expose this to a network.

Usage:
    python3 demo_target.py            # port 8081
    python3 demo_target.py 9090       # custom port
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n")

HOME_HTML = """<!DOCTYPE html><html><head>
<title>WebSentry Demo Corp</title>
<meta name="generator" content="DemoEngine 1.2.3">
</head><body>
<h1>Demo Corp Internal Portal</h1>
<!-- internal host: 192.168.13.37 ; db password: demo-pass-123 (TODO remove) -->
<form action="/search" method="GET"><input name="q" placeholder="Search"><button>Go</button></form>
<form action="/ping" method="GET"><input name="host" placeholder="ping host"><button>Ping</button></form>
<form action="/file" method="GET"><input name="path" placeholder="file path"><button>Open</button></form>
<form action="/redirect" method="GET"><input name="url" placeholder="redirect to"><button>Go</button></form>
<form action="/ssti" method="GET"><input name="name" placeholder="your name"><button>Greet</button></form>
<form action="/login" method="POST"><input name="user" type="text"><input name="pass" type="password"><button>Login</button></form>
<a href="/admin-panel/">Admin panel</a>
<p>Welcome back, {name}</p>
<script src="/app.js"></script>
</body></html>"""

APP_JS = """// Demo JS: leaks a key, DOM sink fed by URL source
const CONFIG = { apiKey: "[REDACTED:aws_access_key]", adminEmail: "root@demo-corp.local" };
function render() {
  var q = new URLSearchParams(location.search).get("q") || "";
  document.getElementById("out").innerHTML = q;
}
"""

LOGIN_FORM = """<html><body><h1>Login</h1>
<form method="POST" action="/login"><input name="user"><input type="password" name="pass"><button>Sign in</button></form>
</body></html>"""

LOGIN_FAIL = """<html><body><h1>Login</h1><p>Invalid username or password.</p>
<form method="POST" action="/login"><input name="user"><input type="password" name="pass"><button>Sign in</button></form>
</body></html>"""

ADMIN_HTML = """<html><head><title>Admin panel</title></head><body>
<h1>Admin panel - sign in</h1><form><input name="user"><input type="password" name="pass"></form>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "DemoServer/1.0"

    def log_message(self, fmt, *args):  # keep console quiet
        pass

    # ------------------------------------------------------------- helpers
    def _send(self, code, body, headers=None, ctype="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Set-Cookie", "sessionid=abc123def456789; Path=/")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _body(self):
        n = self.headers.get("Content-Length")
        if not n:
            return ""
        try:
            return self.rfile.read(int(n)).decode("utf-8", "replace")
        except Exception:
            return ""

    # ------------------------------------------------------------- methods
    def do_GET(self):
        self.route()

    def do_POST(self):
        self.route()

    def do_OPTIONS(self):
        self._send(204, "", {
            "Allow": "GET, POST, PUT, TRACE, OPTIONS",
            "Access-Control-Allow-Methods": "GET, POST, PUT, TRACE, OPTIONS",
        }, ctype="text/plain")

    def do_TRACE(self):
        line = html.escape(str(self.requestline))
        hdr = html.escape(str(self.headers))
        self._send(200, f"<pre>TRACE {line}\n{hdr}</pre>", ctype="text/plain")

    def do_PUT(self):
        self._body()
        self._send(201, "created", ctype="text/plain")

    # ------------------------------------------------------------- routing
    def route(self):
        try:
            self._route()
        except Exception as e:
            self._send(500, f"server error: {html.escape(str(e))}", ctype="text/plain")

    def _route(self):
        import urllib.parse
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        q1 = lambda k, d="": qs.get(k, [d])[0]
        body = self._body()
        form = dict(urllib.parse.parse_qsl(body, keep_blank_values=True))

        if path == "/" and self.command == "GET":
            page = HOME_HTML.replace("{name}", html.escape(q1("name", "guest")))
            self._send(200, page)
        elif path == "/app.js":
            self._send(200, APP_JS, ctype="application/javascript")
        elif path == "/app.js.map":
            self._send(200, json.dumps({"version": 3, "sources": ["app.ts"],
                                        "names": ["apiKey"]}), ctype="application/json")
        elif path == "/search":
            self._send(200, f"<h1>Results for {q1('q')}</h1>"
                            "<p>Nothing found. Raw echo above is intentional (demo).</p>")
        elif path == "/ssti":
            name = q1("name")
            try:
                out = name.replace("{{", "").replace("}}", "").replace("${", "").replace("}", "")
                m = re.fullmatch(r"\s*(\d+)\s*\*\s*(\d+)\s*", out)
                val = str(int(m.group(1)) * int(m.group(2))) if m else html.escape(name)
            except Exception:
                val = "template render error"
            self._send(200, f"<div class='greeting'>Hello {val}</div>")
        elif path == "/ping":
            host = q1("host")
            if re.search(r"[;|`&$]", host) and re.search(r"\bid\b", host):
                self._send(200, "<pre>uid=1000(demo) gid=1000(demo) "
                                "groups=1000(demo)</pre>", ctype="text/plain")
            else:
                self._send(200, f"<pre>PING {html.escape(host)} (simulated)</pre>",
                           ctype="text/plain")
        elif path == "/file":
            p = q1("path")
            norm = p.replace("....//", "../")
            if "/etc/passwd" in norm or "%2e%2e" in norm.lower():
                self._send(200, "<pre>" + PASSWD + "</pre>", ctype="text/plain")
            elif "win.ini" in norm:
                self._send(200, "[fonts]\nsimsun.ttc=1\n[extensions]\n", ctype="text/plain")
            else:
                self._send(404, "not found", ctype="text/plain")
        elif path == "/redirect":
            self.send_response(302)
            self.send_header("Location", q1("url", "/"))
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/login":
            if self.command == "POST":
                self._send(200, LOGIN_FAIL)
            else:
                self._send(200, LOGIN_FORM)
        elif path == "/admin-panel/":
            self._send(200, ADMIN_HTML)
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin-panel/\n"
                            "Disallow: /backup-old/\n", ctype="text/plain")
        elif path == "/.env":
            self._send(200, "DB_PASSWORD=SuperSecret2024!\n"
                            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI\n", ctype="text/plain")
        elif path == "/.git/HEAD":
            self._send(200, "ref: refs/heads/main\n", ctype="text/plain")
        elif path == "/.git/config":
            self._send(200, "[core]\n\trepositoryformatversion = 0\n", ctype="text/plain")
        elif path == "/backup.sql":
            self._send(200, "-- MySQL dump\nCREATE TABLE users (email VARCHAR(255));\n"
                            "INSERT INTO users VALUES('ceo@corp.local');\n",
                       ctype="text/plain")
        elif path == "/actuator":
            self._send(200, json.dumps({"_links": {"self": {"href": "/actuator"},
                                                   "env": {"href": "/actuator/env"}}}),
                       ctype="application/json")
        elif path == "/actuator/env":
            self._send(200, json.dumps({"activeProfiles": ["prod"],
                                        "propertySources": [{"name": "app", "properties": {
                                            "db.password": "hunter2"}}]}),
                       ctype="application/json")
        elif path == "/api/v1/users":
            origin = self.headers.get("Origin")
            headers = {}
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
            self._send(200, json.dumps([
                {"id": 1, "name": "admin", "email": "admin@corp.local"},
                {"id": 2, "name": "dev", "email": "dev@corp.local"}]),
                headers=headers, ctype="application/json")
        elif path == "/api/graphql":
            if "__schema" in body:
                self._send(200, json.dumps({"data": {"__schema": {
                    "types": [{"name": "Query"}, {"name": "User"}]}}}),
                    ctype="application/json")
            else:
                self._send(200, json.dumps({"errors": [{"message":
                                                        "Must provide query string."}]}),
                           ctype="application/json")
        elif path == "/api/graphql/v1":
            self._send(200, json.dumps({"data": {"__schema": {"types": [
                {"name": "Query"}]}}}), ctype="application/json")
        elif path == "/ws":
            key = self.headers.get("Sec-WebSocket-Key")
            if key and self.headers.get("Upgrade", "").lower() == "websocket":
                accept = base64.b64encode(hashlib.sha1(
                    (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                self.send_response(101)
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.send_header("Sec-WebSocket-Accept", accept)
                self.end_headers()
            else:
                self._send(400, "bad request", ctype="text/plain")
        elif path == "/phpinfo.php":
            self._send(200, "<html><body><h1>PHP Version 7.4.3</h1>"
                            "<table><tr><td>allow_url_include</td><td>On</td></tr>"
                            "</table></body></html>")
        elif path == "/crash":
            self._send(500, "<h2>Unhandled error</h2><pre>Traceback (most recent call last):\n"
                            '  File "/app/handlers.py", line 42, in handler\n'
                            "    open(req.path)\n"
                            "TypeError: expected str, bytes or os.PathLike</pre>")
        elif path == "/wp-login.php":
            self._send(200, "<html><body id='login'><form>"
                            "<input type='password' name='pwd'/></form></body></html>")
        elif path == "/wp-json/wp/v2/users":
            self._send(200, json.dumps([{"id": 1, "name": "admin", "slug": "admin"}]),
                       ctype="application/json")
        elif path == "/xmlrpc.php":
            self._send(200, "<methodResponse><params><param><value><array><data>"
                            "<value>system.listMethods</value></data></array></value>"
                            "</param></params></methodResponse>", ctype="text/xml")
        else:
            self._send(404, "<h1>404 Not Found</h1>")


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8081
    server = HTTPServer(("127.0.0.1", port), Handler)
    print(f"[*] Demo target ready on http://127.0.0.1:{port}  (LOCAL ONLY)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
