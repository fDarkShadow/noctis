#!/usr/bin/env python3
"""WordPress with Booking X (CVE-2025-6814): only the plugin README.txt. MODE=patched announces a later release,
MODE=other is a site whose readme belongs to another plugin."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MODE", "patched")
NAME = "Another Booking Plugin" if MODE == "other" else "Booking X - Appointment and Reservation Availability Calendar"
VERSION = "1.1.3" if MODE == "patched" else "1.1.2"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == "/wp-content/plugins/booking-x/README.txt"
        body = (f"=== {NAME} ===\nStable tag: {VERSION}\n" if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
