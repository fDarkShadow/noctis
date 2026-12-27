#!/usr/bin/env python3
"""IceHrm login page "next" parameter mock (CVE-2024-46073).

ICEHRM_MODE:
  vuln     32.4.0: <dir>/app/login.php prints next raw inside value="..." (tags stripped)
  patched  36.x: next is HTML-encoded
  other    catch-all of another product: every path prints next raw
ICEHRM_DIR: install folder, default "" (web root).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ICEHRM_MODE", "patched")
DIR = os.environ.get("ICEHRM_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE != "other" and parts.path != DIR + "/app/login.php":
            self._send(404, "<html><body>Not Found</body></html>")
            return
        nxt = re.sub(r"<[^>]*>", "", parse_qs(parts.query).get("next", [""])[0])
        if MODE == "patched":
            nxt = html.escape(nxt)
        title = "Portal" if MODE == "other" else "IceHrm Login"
        self._send(200, '<html><head><title>%s</title></head><body><form id="loginForm" action="login.php" '
                        'method="POST"><input type="hidden" id="next" name="next" value="%s"/></form>'
                        "</body></html>" % (title, nxt))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
