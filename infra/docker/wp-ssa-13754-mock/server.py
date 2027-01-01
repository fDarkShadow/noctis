#!/usr/bin/env python3
"""Simply Schedule Appointments readme mock (CVE-2025-13754). MOCK_VARIANT=other: another plugin."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")
VERSION = "1.6.9.15" if VULN else "1.6.9.17"
NAME = "Another Booking Plugin" if VARIANT == "other" else "Appointment Booking Calendar \u2014 Simply Schedule Appointments Booking Plugin"
README = "=== %s ===\nStable tag:        %s\n\n== Changelog ==\n\n= %s =\n* Update\n" % (NAME, VERSION, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not Found")
        path = url.path[len(PREFIX):]
        route = query.get("rest_route", [""])[0]
        if path == "/wp-content/plugins/simply-schedule-appointments/readme.txt":
            return self._send(200, README, "text/plain")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
