#!/usr/bin/env python3
"""KiviCare - Clinic & Patient Management System (EHR) readme: vuln announces 3.6.6, patched 3.6.7; MOCK_MODE=other serves another plugin's readme."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/kivicare-clinic-management-system/README.txt":
            if MODE == "other":
                return self._send(200, "=== Clinic Booking ===\nStable tag: 1.0.0\n")
            tag = "3.6.6" if MODE == "vuln" else "3.6.7"
            return self._send(200, "=== KiviCare - Clinic & Patient Management System (EHR) ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n" % (tag, "Version 3.6.7"))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
