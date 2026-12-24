#!/usr/bin/env python3
"""PHProxy _proxurl SSRF mock (CVE-2025-52362).

PHPROXY52362_MODE:
  vuln     footer "PHProxy v1.1.1"; fetches the base64 _proxurl unless its host matches the text filter
  patched  footer "PHProxy v1.3.3" (above the advisory range); never fetches
  other    another proxy page with a _proxurl field and no PHProxy footer
PHPROXY52362_DIR: install folder, default "" (web root).
"""
import base64
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPROXY52362_MODE", "patched")
DIR = os.environ.get("PHPROXY52362_DIR", "").rstrip("/")
FILTER = re.compile(r"^127\.|192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.|localhost", re.I)
FORM = ('<html><head><title>PHProxy</title></head><body><form method="post">'
        '<input type="text" name="_proxurl"/></form>%s</body></html>')
FOOTER = '<center><small><a href="https://github.com/PHProxy/phproxy">PHProxy</a> v%s</small></center>'
FOOTER_10 = '<center><small>PHProxy v%s</small></center>'  # releases 1.0 to 1.0.2 have no link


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
        if parts.path != DIR + "/index.php":
            return self._send(404, "Not Found")
        version = {"vuln": os.environ.get("PHPROXY52362_VERSION", "1.1.1"), "patched": "1.3.3"}.get(MODE)
        url = parse_qs(parts.query).get("_proxurl")
        if url and MODE == "vuln":
            target = base64.b64decode(url[0]).decode()
            if not FILTER.search(urlsplit(target).hostname or ""):
                try:
                    urllib.request.urlopen(target, timeout=5).close()
                except OSError:
                    pass
        self._send(200, FORM % ((FOOTER_10 if version.startswith("1.0") else FOOTER) % version if version else ""))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
