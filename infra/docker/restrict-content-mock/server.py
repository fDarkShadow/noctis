#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        readme = "=== Membership Plugin - Restrict Content ===\nContributors: mock\nStable tag: %s\n\n== Description ==\n"
        if MODE != "other" and self.path == "/wp-content/plugins/restrict-content/readme.txt":
            self._send(200, readme % ("3.2.20" if MODE == "vuln" else "3.2.21"), "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
