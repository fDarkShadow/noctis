#!/usr/bin/env python3
"""Semantic Enterprise Wiki Special:FormEdit target XSS mock (CVE CVE-2012-1212).

SMW_MODE:
  vuln     <dir>/index.php/Special:FormEdit?target=X prints X in a JS string, only quotes escaped
  patched  the value is HTML-encoded
  echo     honeypot: every path prints the whole request back raw
SMW_DIR: install folder, default ""; other paths answer 404 (echo answers everywhere).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SMW_MODE", "patched")
DIR = os.environ.get("SMW_DIR", "")
SCRIPT = DIR + "/index.php/Special:FormEdit"
GATE = DIR + "/index.php/Main_Page"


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
        path = unquote(parts.path)
        if MODE == "echo":
            self._send(200, "<html><body>SMW semantic enterprise wiki<script>var t = '%s';</script></body></html>" % unquote(self.path))
        elif path == GATE:
            self._send(200, "<html><body>SMW semantic enterprise wiki</body></html>")
        elif path == SCRIPT:
            v = parse_qs(parts.query).get("target", [""])[0]
            shown = v.replace("'", "\\'")
            if MODE != "vuln":
                shown = v.replace("\\", "\\\\").replace("'", "\\'")
            self._send(200, "<html><body><script>var t = '%s';</script></body></html>" % shown)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
