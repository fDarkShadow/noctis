#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: affected release. patched: later release. absent: no plugin.
MODE = os.environ.get("WP_EVENT_MANAGER_32225_MODE", "patched")
PREFIX = os.environ.get("WP_EVENT_MANAGER_32225_PREFIX", "")
VERSION = "3.2.0" if MODE != "patched" else "3.2.1"
README = "=== WP Event Manager – Events Calendar, Registrations ===\nContributors: x\nStable tag: " + VERSION + "\n\n== Changelog ==\n\n= " + VERSION + " =\n* Release.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "absent" and self.path == PREFIX + "/wp-content/plugins/wp-event-manager/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
