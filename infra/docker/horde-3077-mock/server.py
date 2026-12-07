#!/usr/bin/env python3
"""Horde mock for CVE-2010-3077 / CVE-2010-3694 (util/icon_browser.php 'subdir' reflected XSS).

vuln    (HORDE3077_MODE=vuln):    Horde <= 3.3.8. icon_browser.php prints the
        subdir parameter back inside the "Subdirectory ... not found" error
        without HTML-encoding it.
patched (HORDE3077_MODE=patched): the parameter is HTML-encoded.

Horde lives under HORDE3077_BASE (default /horde; empty = web root).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("HORDE3077_MODE", "patched") == "vuln"
BASE = os.environ.get("HORDE3077_BASE", "/horde").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == BASE + "/util/icon_browser.php":
            q = parse_qs(u.query)
            subdir = q.get("subdir", [""])[0]
            shown = subdir if VULN_MODE else html.escape(subdir)
            self._send(200, "<html><head><title>Icon Browser</title></head><body>"
                       "<h1>Icon Browser</h1><p>Subdirectory %s not found.</p></body></html>" % shown)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
