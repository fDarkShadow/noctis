#!/usr/bin/env python3
"""Salon Booking System readme. Modes: vuln, patched, other (another plugin's readme)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SALON_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/salon-booking-system/readme.txt":
            name = "Another Booking Plugin" if MODE == "other" else "Salon Booking System - Free Version"
            tag = "10.30.26" if MODE == "patched" else "10.30.25"
            return self._send(200, "=== " + name + " ===\nStable tag: " + tag + "\n", "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
