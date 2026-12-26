#!/usr/bin/env python3
"""WP Mailster plugin readme version mock (CVE-2024-53804).

WPMAILSTER_MODE
  vuln     readme.txt announces the last affected release (1.8.16.0)
  patched  readme.txt announces the fixed release (1.8.17.0)
MOCK_VARIANT
  other    no plugin at all (every path 404)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPMAILSTER_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
VERSION = "1.8.16.0" if MODE == "vuln" else "1.8.17.0"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if VARIANT == "other":
            return self._send(404, "not found")
        if path in ("/wp-content/plugins/wp-mailster/readme.txt",
                    "/wordpress/wp-content/plugins/wp-mailster/readme.txt",
                    "/blog/wp-content/plugins/wp-mailster/readme.txt",
                    "/wp/wp-content/plugins/wp-mailster/readme.txt"):
            return self._send(200, "=== WP Mailster ===\nStable tag: %s\n" % VERSION)
        self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
