#!/usr/bin/env python3
"""Mock for CVE-2006-2247 — WebCalendar login.php user enumeration.

Modes (WC2247_MODE): vuln (unknown user -> "Invalid login: no such user"),
patched (same generic message for any failed login). WC2247_DIR serves it under a sub-directory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("WC2247_MODE", "patched") == "vuln"
BASE = os.environ.get("WC2247_DIR", "").rstrip("/")
FORM = ('<html><body><form action="login.php" method="post">'
        '<input name="login" id="user" size="15" /><input name="password" type="password" />'
        '</form>%s</body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == BASE + "/login.php":
            self._send(200, FORM % "")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        if self.path.split("?")[0] != BASE + "/login.php":
            return self._send(404, "Not found")
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        msg = "Invalid login: no such user" if VULN else "Invalid login"
        self._send(200, FORM % ("<span class=\"error\">%s</span>" % msg))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
