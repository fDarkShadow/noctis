#!/usr/bin/env python3
# PIEREG_SOCIAL_MODE: vuln (readme 1.7.7), patched (1.7.8), other (free Pie Register readme).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PIEREG_SOCIAL_MODE", "patched")
TITLE = "Registration Forms - Pie Register" if MODE == "other" else "Pie Register - Social Sites Login (Add on)"
TAG = "1.7.8" if MODE == "patched" else "1.7.7"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/pie-register-social-site/readme.txt":
            self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, TAG))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
