#!/usr/bin/env python3
"""e107 content_preset.php query XSS mock (CVE-2013-2750).

E107_2750_MODE:
  vuln     <dir>/e107_plugins/content/handlers/content_preset.php prints "query" unencoded
  patched  "query" is HTML-encoded
  echo     honeypot: every path prints every query value unencoded
E107_2750_DIR: e107 folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("E107_2750_MODE", "patched")
DIR = os.environ.get("E107_2750_DIR", "").rstrip("/")
SCRIPT = DIR + "/e107_plugins/content/handlers/content_preset.php"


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
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("query", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, "<html><body><div class='preset'>Preset query: %s</div></body></html>" % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
