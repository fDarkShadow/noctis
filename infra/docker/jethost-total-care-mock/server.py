#!/usr/bin/env python3
"""WordPress + JetHost Total Care mock (CVE-2026-132068).

MOCK_MODE: vuln (2.5.1 with a backup), nobackup (2.5.1, no setting saved yet), patched (2.5.2, old copy deleted),
fixed_leftover (2.5.2 with a copy someone else made), echo (every .bak path returns the configuration),
other (the backup without the plugin).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
VERSION = "2.5.2" if MODE in ("patched", "fixed_leftover") else "2.5.1"
README = ("=== JetHost Total Care \u2013 Security & Enhancements ===\nContributors: jethost\n"
          "Stable tag: %s\nLicense: GPLv2\n" % VERSION)
CONFIG = ("<?php\ndefine( 'DB_NAME', 'wordpress' );\ndefine( 'DB_USER', 'wordpress' );\n"
          "define( 'DB_PASSWORD', 'mock-only-password' );\ndefine( 'AUTH_KEY', 'mock-only-key' );\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/jethost-total-care/readme.txt" and MODE != "other":
            self._send(200, README)
        elif self.path == "/wp-config.php.bak" and MODE in ("vuln", "fixed_leftover", "other"):
            self._send(200, CONFIG)
        elif MODE == "echo" and self.path.endswith(".bak"):
            self._send(200, CONFIG)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
