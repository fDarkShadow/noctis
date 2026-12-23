#!/usr/bin/env python3
"""ProfileGrid readme mock. PROFILEGRID_MODE: vuln | patched | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PROFILEGRID_MODE", "patched")
# Overrides the announced version, for feeds with another affected range.
VERSION = os.environ.get("PROFILEGRID_VERSION", "")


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
        if self.path == "/wp-content/plugins/profilegrid-user-profiles-groups-and-communities/readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 5.9.9.5\n")
            v = VERSION or ("5.9.9.5" if MODE == "vuln" else "5.9.9.6")
            return self._send(200, "=== ProfileGrid \u2013 User Profiles, Groups and Communities  ===\nStable tag: %s\n" % v)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
