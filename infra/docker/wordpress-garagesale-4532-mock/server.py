#!/usr/bin/env python3
"""WordPress GarageSale printAdminUsersList_Footer.tpl.php page XSS mock (CVE-2014-4532).

GARAGESALE4532_MODE:
  vuln     <dir>/wp-content/plugins/garagesale/templates/printAdminUsersList_Footer.tpl.php prints "page" unencoded
  patched  "page" is HTML-encoded
  echo     honeypot: every path prints every query value unencoded, with the plugin marker
GARAGESALE4532_DIR: WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("GARAGESALE4532_MODE", "patched")
DIR = os.environ.get("GARAGESALE4532_DIR", "").rstrip("/")
PAGE = '<html><body><div id="garagesale-filter"></div><script>var page = "%s";</script></body></html>'
SCRIPT = DIR + "/wp-content/plugins/garagesale/templates/printAdminUsersList_Footer.tpl.php"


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
            self._send(200, PAGE % " ".join(params.values()))
            return
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("page", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, PAGE % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
