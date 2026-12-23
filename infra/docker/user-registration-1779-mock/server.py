#!/usr/bin/env python3
"""User Registration & Membership CVE-2026-1779: plugin readme. URM_OTHER=1: another plugin's readme."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("URM_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/wp-content/plugins/user-registration/readme.txt":
            if os.environ.get("URM_OTHER") == "1":
                return self._send(200, "=== Other Forms ===\nStable tag: 1.0.0\n")
            version = "5.1.2" if VULN else "5.1.3"
            return self._send(200, f"=== User Registration & Membership - Free & Paid Memberships ===\nContributors: WPEverest\nStable tag: {version}\n")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
