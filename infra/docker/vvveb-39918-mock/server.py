#!/usr/bin/env python3
"""Vvveb installer mock (CVE-2026-39918).

VVVEB_MODE: vuln (open installer, pre-1.0.8.1 stylesheet), vuln_docroot (same, document root in public/),
patched (open installer, 1.0.8.1 stylesheet), installed (installer redirects to the site), other (another product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VVVEB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        css = "/install/default/css/install.css" if MODE == "vuln_docroot" else "/public/install/default/css/install.css"
        if MODE == "other":
            self._send(200, "<html><title>Setup</title><body>.list-card</body></html>")
        elif path == "/install/index.php":
            if MODE == "installed":
                self._send(302, "", headers=[("Location", "/")])
            else:
                self._send(200, "<html><head><title>Vvveb install</title></head><body></body></html>")
        elif path == css:
            extra = ".homepage iframe { position: relative; }\n" if MODE == "patched" else ""
            self._send(200, ".list-card .card { padding: 0; }\n" + extra, "text/css")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._send(500, "the feed must never submit the installer")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
