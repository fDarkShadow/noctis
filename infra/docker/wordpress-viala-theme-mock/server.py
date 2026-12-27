#!/usr/bin/env python3
"""Viala theme contact form on a missing page (CVE-2024-44029). VIALA_MODE=vuln echoes cp_name raw (1.3.1),
anything else escapes it. VIALA_REFLECT=off hides the form, leaving the version only. PHP magic quotes are reproduced."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("VIALA_MODE", "patched") == "vuln"
REFLECT = os.environ.get("VIALA_REFLECT", "on") != "off"
VERSION = "1.3.1" if VULN else "1.4.0"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/themes/viala/style.css":
            return self._send(200, "/*\nTheme Name: Viala\nVersion: %s\n*/\n" % VERSION, "text/css")
        self._send(404, "<h2>Are you lost?</h2>")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
        if not REFLECT:
            return self._send(404, "<h2>Are you lost?</h2>")
        name = form.get("cp_name", [""])[0].replace('"', '\\"')
        if not VULN:
            name = html.escape(name)
        self._send(404, '<form id="contactform"><input type="text" class="textbox" id="cp_name" name="cp_name" value="%s" /></form>' % name)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
