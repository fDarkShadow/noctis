#!/usr/bin/env python3
"""WordPress home page calling Password only login's pol_showform(), plus the plugin readme.

POL_MODE: vuln (redirect_to printed as WordPress slashes it, unescaped), patched (escaped, later readme),
noform (affected readme, no form on the home page), escaped (affected readme, form that escapes the parameter), echo (reflects the parameter outside any plugin form).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("POL_MODE", "patched")
VERSION = "0.3" if MODE == "patched" else "0.2"
README = f"=== Password only login ===\nContributors: calvaweb\nStable tag: {VERSION}\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/password-only-login/readme.txt" and MODE != "echo":
            return self._send(200, README, "text/plain")
        if url.path != "/":
            return self._send(404, "Not found")
        value = parse_qs(url.query).get("redirect_to", ["/"])[0]
        value = value.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")
        if MODE == "echo":
            return self._send(200, f'<input name="redirect_to" value="{value}" />')
        if MODE == "noform":
            return self._send(200, "<html><body>Blog</body></html>")
        if MODE in ("patched", "escaped"):
            value = html.escape(value)
        self._send(200, '<form name="form" method="POST" action="/">\n<div class="pol_form">\n'
                        f'<input type="hidden" name="redirect_to" value="{value}" />\n</div>\n</form>\n')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
