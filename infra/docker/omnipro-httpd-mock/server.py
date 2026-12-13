#!/usr/bin/env python3
# Mock for CVE-2001-0778 — OmniPro HTTPd script source disclosure.
# OMNIPRO_MODE: vuln (/test.php%20 returns the PHP source, /test.php is "executed"),
# patched (the encoded-space path 404s), honeypot (the same PHP text for every path).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OMNIPRO_MODE", "patched")
SOURCE = b"<?php\n$x = 'secret';\necho 'hello';\n?>\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "OmniHTTPd/2.08"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline.split(" ")[1]
        if MODE == "honeypot":
            self._send(200, SOURCE, "text/plain")
        elif MODE == "vuln" and raw == "/test.php%20":
            self._send(200, SOURCE, "text/plain")
        elif raw == "/test.php":
            self._send(200, b"hello")
        else:
            self._send(404, b"Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
