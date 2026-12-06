#!/usr/bin/env python3
"""Mock for CVE-2012-1495 — WebCalendar login page footer with the release.

Modes (WC1495_MODE): vuln (v1.2.4), patched (v1.2.5). WC1495_DIR serves it under a sub-directory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VER = "v1.2.4" if os.environ.get("WC1495_MODE", "patched") == "vuln" else "v1.2.5"
BASE = os.environ.get("WC1495_DIR", "").rstrip("/")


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
            self._send(200, '<html><body><form action="login.php" method="post"></form>'
                       '<a href="http://www.k5n.us/webcalendar.php" id="programname">'
                       f'WebCalendar {VER} (28 Sep 2008)</a></body></html>')
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
