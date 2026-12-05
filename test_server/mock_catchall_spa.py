#!/usr/bin/env python3
"""
Mock replica of quickkaro.in as observed on 2026-12-05 (Flutter SPA).

Reproduces the catch-all behaviour that caused WebSentry v2.0 to emit ~35
false positives: EVERY path returns the same index.html. Also serves:
  - a REAL /.DS_Store (Bud1 magic, distinct size)  -> must still be found
  - missing security headers (no HSTS/XFO/XCTO/RP/PP/COOP/CORP)
  - Google Maps + Firebase API keys in the page     -> low, restriction note
  - flutter_inappwebview web_support.js (sink+src)  -> low [third-party lib]
  - firebase *.js.map on a third-party host         -> must NOT be reported
"""
import http.server
import socketserver
import sys

INDEX = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="generator" content="QuickKaro Flutter Web">
<title>QuickKaro</title>
<script src="flutter.js?version=7.6"></script>
<script src="https://maps.googleapis.com/maps/api/js?key=AIzaSyA11c06EwJ7SahxA5FvRF2-_rgI0TPZDwo&loading=async&callback=Function.prototype"></script>
<script type="application/javascript" src="/assets/packages/flutter_inappwebview_web/assets/web/web_support.js"></script>
<script src="https://www.gstatic.com/firebasejs/8.10.1/firebase-app.js"></script>
<script src="https://www.gstatic.com/firebasejs/8.10.1/firebase-messaging.js"></script>
<script>
  var firebaseConfig = {
    apiKey: "AIzaSyBizhoQJCQqJuhnTAmum8rTf2PncDU8oCw",
    authDomain: "quickkaro.firebaseapp.com",
    projectId: "quickkaro",
  };
  var qkDesc = "QuickKaro - India ki apni marketplace. Sell buy rent services.";
</script>
</head>
<body><flutter-view></flutter-view></body>
</html>
""".encode()

WEB_SUPPORT_JS = b"""// flutter_inappwebview_web - bundled library asset
var outEl = document.getElementById('app-root');
if (outEl) { outEl.innerHTML = location.href; }
window.addEventListener('message', function(e) { console.log(e.data); });
"""

DS_STORE = (b"\x00\x00\x00\x01Bud1" + b"\x00" * 200 +
            b"names blobbackupUpgradespotlightloc" + b"\x00" * 5800)

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 9102


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code, body, ctype="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # deliberately missing: HSTS, X-Frame-Options, X-Content-Type-Options,
        # Referrer-Policy, Permissions-Policy, COOP, CORP
        self.send_header("content-security-policy", "upgrade-insecure-requests")
        self.send_header("server", "LiteSpeed")
        self.send_header("platform", "hostinger")
        self.send_header("panel", "hpanel")
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def do_HEAD(self):
        self.route()

    def do_GET(self):
        self.route()

    def do_POST(self):
        # consume the request body - http.server does NOT do this itself and
        # leftover bytes would be parsed as the next request line (desync!)
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n:
                self.rfile.read(n)
        except (ValueError, OSError):
            pass
        self.route()

    def route(self):
        p = self.path.split("?")[0]
        if p == "/.DS_Store":
            self._send(200, DS_STORE, "text/plain")
        elif p.endswith("web_support.js"):
            self._send(200, WEB_SUPPORT_JS, "application/javascript")
        else:
            # catch-all: EVERY unknown path (and /fetch?url=, POSTs, etc.)
            # returns the same index.html - exactly like the real SPA
            self._send(200, INDEX, "text/html")

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    with socketserver.ThreadingTCPServer(("127.0.0.1", PORT), Handler) as httpd:
        print(f"mock quickkaro SPA on http://127.0.0.1:{PORT}")
        httpd.serve_forever()
