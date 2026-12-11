#!/usr/bin/env python3
# Mock for CVE-2019-3948 — Amcrest /videotalk unauthenticated audio stream.
# AMCREST_MODE: vuln (/videotalk streams Audio/DHAV, 401 elsewhere), patched (401 on /videotalk),
# honeypot (Audio/DHAV for every path).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AMCREST_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if MODE == "honeypot" or (MODE == "vuln" and self.path.split("?")[0] == "/videotalk"):
            self.send_response(200)
            self.send_header("Content-Type", "Audio/DHAV")
            self.end_headers()
            self.wfile.write(b"DHAV" + b"\x00" * 32)
            return
        body = b"Unauthorized"
        self.send_response(401)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
