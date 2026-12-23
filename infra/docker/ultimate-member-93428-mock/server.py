#!/usr/bin/env python3
"""WordPress site with Ultimate Member for CVE-2026-93428 (only the plugin readme is served).

UM_MODE=vuln announces 2.13.1, patched announces 2.14.0; MODE=other answers with another plugin's readme.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("UM_MODE", "patched") == "vuln"
MODE = os.environ.get("MODE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/wp-content/plugins/ultimate-member/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "Ultimate Member – User Profile, Registration, Login"
            version = "2.13.1" if VULN else "2.14.0"
            self._send(200, f"=== {name} ===\nStable tag: {version}\n\n== Changelog ==\n= {version}: December 1, 2026 =\n* Fix\n")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
