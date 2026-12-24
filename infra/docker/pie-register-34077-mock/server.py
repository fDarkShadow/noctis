#!/usr/bin/env python3
# PIEREG_MODE: vuln (readme 3.7.1.4), patched (3.7.1.5), other (another plugin's readme).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PIEREG_MODE", "patched")
TITLE = "Other Form Builder" if MODE == "other" else "Registration Forms - User profile, Payment Gateways"
TAG = "3.7.1.5" if MODE == "patched" else "3.7.1.4"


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
        if self.path == "/wp-content/plugins/pie-register/readme.txt":
            self._send(200, "=== %s ===\nContributors: %s\nStable tag: %s\n" % (TITLE, "someone" if MODE == "other" else "pieregister, genetech", TAG))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
