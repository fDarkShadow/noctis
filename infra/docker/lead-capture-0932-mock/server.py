#!/usr/bin/env python3
"""Lead Capture Page System admin/login.php message XSS mock (CVE-2012-0932).

LCPS_MODE:
  vuln     <dir>/admin/login.php prints message raw
  patched  message is HTML-encoded
  echo     honeypot: every path prints the raw query string (plus the product link on /login.php)
LCPS_DIR: install folder, default ""; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LCPS_MODE", "patched")
DIR = os.environ.get("LCPS_DIR", "").rstrip("/")
FOOTER = '<p>Powered By <a href="http://leadcapturepagesystem.com/">Lead Capture Page System</a></p>'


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
        if MODE == "echo":
            self._send(200, "<html><body>%s%s</body></html>" % (unquote(parts.query), FOOTER))
            return
        if parts.path == DIR + "/login.php":
            self._send(200, "<html><body><h1>Sign up</h1>%s</body></html>" % FOOTER)
        elif parts.path == DIR + "/admin/login.php":
            msg = parse_qs(parts.query, keep_blank_values=True).get("message", [""])[0]
            if MODE != "vuln":
                msg = html.escape(msg)
            self._send(200, "<html><body><form><div class=\"msg\">%s</div>"
                            "<input name=\"user\"></form></body></html>" % msg)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
