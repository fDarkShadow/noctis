#!/usr/bin/env python3
# Mock for CVE-2024-12984 — Amcrest /web_caps/webCapsConfig unauthenticated disclosure.
# AMCREST_MODE: vuln (capability JSON on that path, 401 elsewhere), patched (401 everywhere),
# honeypot (capability JSON for every path).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AMCREST_MODE", "patched")
CAPS = b'{"deviceType":"IP2M-841B","WebVersion":"3.2.1.1250084","AccessFilter":true}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if MODE == "honeypot" or (MODE == "vuln" and self.path.split("?")[0] == "/web_caps/webCapsConfig"):
            body, code, ct = CAPS, 200, "application/json"
        else:
            body, code, ct = b"Unauthorized", 401, "text/plain"
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
