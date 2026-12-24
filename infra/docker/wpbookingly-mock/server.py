#!/usr/bin/env python3
"""/wp-content/plugins/service-booking-manager/readme.txt. WPBOOKINGLY_MODE: vuln | patched | other"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPBOOKINGLY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/wp-content/plugins/service-booking-manager/readme.txt":
            return self._send(404, "Not found")
        # like the real releases, the tag lags: fixed 1.3.2 announces 1.3.1
        version = "1.3.1" if MODE == "patched" else "1.2.7"
        head = "=== Another Plugin ===" if MODE == "other" else "=== Service Booking & Scheduling Solution | All-in-one Booking Systems ==="
        self._send(200, head + "\nStable tag: " + version + "\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
