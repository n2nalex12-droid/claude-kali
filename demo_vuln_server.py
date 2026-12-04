#!/usr/bin/env python3
"""Deliberately vulnerable demo app on localhost - for testing vuln_detector.py"""
import http.server
import socketserver
import urllib.parse

PORT = 8080

PAGE = """<html><head><title>Demo Shop</title></head>
<body><h1>Demo Shop</h1>
<form action="/search" method="GET">
<input name="q" placeholder="search products">
<button>Search</button>
</form>
<div class="cookie-banner">Set-Cookie: session=abc123; Path=/</div>
</body></html>"""


class DemoHandler(http.server.BaseHTTPRequestHandler):
    def _send(self, code, body, headers=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "DemoServer/1.2.3")
        self.send_header("Set-Cookie", "session=abc123; Path=/")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path, qs = parsed.path, urllib.parse.parse_qs(parsed.query)

        if path == "/":
            self._send(200, PAGE)
        elif path == "/search":
            q = qs.get("q", [""])[0]
            # VULN 1: reflected XSS (no encoding)
            if "<script" in q or "onerror" in q or "onload" in q:
                body = f"<html><body>Results for: {q}</body></html>"
                self._send(200, body)
            else:
                self._send(200, f"<html><body>Results for: {urllib.parse.quote(q)}</body></html>")
        elif path == "/product":
            pid = qs.get("id", [""])[0]
            # VULN 2: error-based SQLi simulation (error message leak)
            if "'" in pid or '"' in pid or "OR 1=1" in pid.upper():
                body = "<html><body>Warning: mysql_ error: You have an error in your SQL syntax; check the manual</body></html>"
                self._send(500, body)
            else:
                self._send(200, "<html><body>Product details</body></html>")
        elif path == "/.env":
            # VULN 3: exposed .env
            self._send(200, "DB_PASSWORD=supersecret123\nAPI_KEY=sk_live_xxx")
        elif path == "/phpinfo.php":
            self._send(200, "<html><body>phpinfo() output...</body></html>")
        elif path == "/uploads/":
            # VULN 4: directory listing
            self._send(200, "<html><body><h1>Index of /uploads</h1><a href='a.txt'>a.txt</a><a href='b.zip'>b.zip</a></body></html>")
        elif path == "/redirect":
            # VULN 5: open redirect
            target = qs.get("url", [""])[0]
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def log_message(self, *a):
        pass


class ReuseTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    with ReuseTCPServer(("127.0.0.1", PORT), DemoHandler) as httpd:
        print(f"Demo vulnerable app running on http://127.0.0.1:{PORT}")
        httpd.serve_forever()
