#!/usr/bin/env python3
"""Appointment Booking Calendar readme (CVE-2016-20084). Modes: vuln (1.1.24), patched (1.1.25),
current (1.4.14), other (another plugin)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("ABC20084_MODE", "patched")
README = {
    "vuln": "=== Appointment Booking Calendar ===\nStable tag: trunk\n\n= 1.1.23 =\n\n= 1.1.24 =\n",
    "patched": "=== Appointment Booking Calendar ===\nStable tag: trunk\n\n= 1.1.24 =\n\n= 1.1.25 =\n",
    "current": "=== Appointment Booking Calendar ===\nStable tag: 1.4.14\n\n= 1.0.1 =\n",
    "other": "=== Another Calendar ===\nStable tag: 1.0.0\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/wp-content/plugins/appointment-booking-calendar/README.txt":
            return self._send(200, README[MODE])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
