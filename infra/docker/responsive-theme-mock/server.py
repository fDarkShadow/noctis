#!/usr/bin/env python3
"""Responsive WordPress theme style.css (CVE-2024-2848). Modes: vuln (5.0.2), patched (5.0.3), subdir (vulnerable
under /wordpress), other (another theme named Responsive Portfolio)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("RESPONSIVE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ctype="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        prefix = "/wordpress" if MODE == "subdir" else ""
        if self.path != prefix + "/wp-content/themes/responsive/style.css":
            self._send(404, "Not found")
            return
        name = "Responsive Portfolio" if MODE == "other" else "Responsive"
        version = "5.0.3" if MODE == "patched" else "5.0.2"
        self._send(200, "/**\n * Theme name:\t%s\n * Version:\t\t%s\n * Author:\t\tCyberChimps\n */\n" % (name, version),
                   "text/css")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
