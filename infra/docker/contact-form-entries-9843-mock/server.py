#!/usr/bin/env python3
"""Database for Contact Form 7, WPforms, Elementor forms mock (CVE-2026-9843, CVE-2026-115867, CVE-2025-7384). CFE_VERSION overrides the announced version.

CFE_MODE: vuln (1.5.1), patched (1.5.2), other (another plugin's readme at the same path), subdir (vuln, WordPress in /wordpress),
vuln_old (1.2.3, earlier readme title).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CFE_MODE", "patched")
PREFIX = "/wordpress" if MODE == "subdir" else ""
VERSION = "1.5.1" if MODE in ("vuln", "subdir") else "1.2.3" if MODE == "vuln_old" else "1.5.2"
VERSION = os.environ.get("CFE_VERSION") or VERSION


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != PREFIX + "/wp-content/plugins/contact-form-entries/readme.txt":
            return self._send(404, "Not found")
        title, version = ("Database for Contact Form 7, WPforms, Elementor forms", VERSION)
        if MODE == "vuln_old":
            title = "Contact Form Entries - Contact Form 7, WPforms and more"
        if MODE == "other":
            title, version = ("Some Other Plugin", "1.0.0")
        self._send(200, "=== %s ===\nContributors: noctis\nStable tag: %s\n" % (title, version))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
