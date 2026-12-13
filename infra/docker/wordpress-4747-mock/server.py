#!/usr/bin/env python3
"""WordPress Processing Embed plugin popup.php pluginurl XSS mock (CVE CVE-2010-4747).

WPEMBED_MODE:
  vuln     <dir>/wp-content/plugins/wordpress-processing-embed/data/popup.php?pluginurl=X prints X raw
  patched  the value is HTML-encoded
  echo     honeypot: every path prints the whole request back raw
WPEMBED_DIR: install folder, default ""; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WPEMBED_MODE", "patched")
DIR = os.environ.get("WPEMBED_DIR", "")
SCRIPT = DIR + "/wp-content/plugins/wordpress-processing-embed/data/popup.php"
GATE = DIR + "/wp-content/plugins/wordpress-processing-embed/readme.txt"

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
            self._send(200, "<html><body>Wordpress Processing Embed%s</body></html>" % unquote(self.path))
        elif path == GATE:
            self._send(200, "<html><body>Wordpress Processing Embed</body></html>")
        elif path == SCRIPT:
            v = parse_qs(parts.query).get("pluginurl", [""])[0]
            shown = v if MODE == "vuln" else html.escape(v)
            self._send(200, "<html><body><div class=\"embed\">%s</div></body></html>" % shown)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()

if __name__ == "__main__":
    serve(Handler, HTTPServer)
