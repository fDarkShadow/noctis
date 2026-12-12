#!/usr/bin/env python3
"""Kerio Control dologin.php hash XSS mock (no CVE).

KERIO_MODE:
  vuln     /admin/internal/dologin.php answers 302 (no Location) with the decoded hash value in an anchor
  patched  the hash value is HTML-encoded
  echo     catch-all: every path answers 302 (no Location) with the decoded hash value, unencoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("KERIO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE != "echo" and parts.path != "/admin/internal/dologin.php":
            body = b"Not Found"
            self.send_response(404)
        else:
            h = parse_qs(parts.query).get("hash", [""])[0]
            if MODE == "patched":
                h = html.escape(h)
            body = ("<html><body>Redirect <a href=\"/login\">%s</a></body></html>" % h).encode()
            self.send_response(302)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
