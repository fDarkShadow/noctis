#!/usr/bin/env python3
"""ChurchCRM API authentication (CVE-2026-39339). Modes (CHURCH_MODE): vuln, patched, open (no authentication at all)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CHURCH_MODE", "patched")
PREFIX = os.environ.get("CHURCH_PREFIX", "")
ROLES = '[{"Id":2,"OptionId":1,"OptionSequence":1,"OptionName":"Head of Household"}]'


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
        path = urlsplit(self.path).path
        if path != PREFIX + "/api/persons/roles":
            return self._send(404, "Not found")
        public = MODE == "vuln" and "api/public" in self.path
        if MODE == "open" or public:
            self._send(200, ROLES, "application/json")
        else:
            self._send(401, '{"error":"No logged in user","code":401}', "application/json")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
