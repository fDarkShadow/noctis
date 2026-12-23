#!/usr/bin/env python3
"""Avada Builder mock (CVE-2026-8713).

AVADA_MODE: vuln (3.15.3), patched (3.15.4), other (another plugin's readme at the same path), subdir (vuln, WordPress in /wordpress),
vuln_pot (no readme, version only in the translation template).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AVADA_MODE", "patched")
PREFIX = "/wordpress" if MODE == "subdir" else ""
VERSION = "3.15.3" if MODE in ("vuln", "subdir", "vuln_pot") else "3.15.4"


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
        if MODE == "vuln_pot":
            if self.path == "/wp-content/plugins/fusion-builder/languages/fusion-builder.pot":
                return self._send(200, 'msgid ""\nmsgstr ""\n"Project-Id-Version: Avada Builder %s\\n"\n' % VERSION)
            return self._send(404, "Not found")
        if self.path != PREFIX + "/wp-content/plugins/fusion-builder/readme.txt":
            return self._send(404, "Not found")
        title, version = ("Avada Builder", VERSION)
        if MODE == "other":
            title, version = ("Some Other Plugin", "1.0.0")
        self._send(200, "=== %s ===\nContributors: noctis\nStable tag: %s\n" % (title, version))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
