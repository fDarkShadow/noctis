#!/usr/bin/env python3
"""PHP Address Book 7.0.0 mock — index.php group parameter XSS (CVE-2012-2903).

PAB2903_MODE:
  vuln     index.php prints the group parameter unencoded
  patched  group is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no application marker)
PAB2903_DIR: install directory, default "" (web root); other paths answer 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PAB2903_MODE", "patched")
BASE = os.environ.get("PAB2903_DIR", "").rstrip("/")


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
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != BASE + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        group = params.get("group", "")
        if MODE != "vuln":
            group = html.escape(group)
        self._send(200, '<html><head><meta name="generator" content="PHP-Addressbook v7.0.0">'
                        "<title>Address book</title></head><body>"
                        '<form><input type="hidden" name="group" value="%s"></form>'
                        "<p>Address book</p></body></html>" % group)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
