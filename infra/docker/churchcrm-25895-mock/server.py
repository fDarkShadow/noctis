#!/usr/bin/env python3
"""ChurchCRM composer.json (CVE-2024-25895). Modes (CHURCH_MODE): vuln (5.5.0), patched (5.9.1), subdir (5.5.0 under /crm), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CHURCH_MODE", "patched")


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
        prefix = "/crm" if MODE == "subdir" else ""
        if urlsplit(self.path).path != prefix + "/composer.json":
            return self._send(404, "Not found")
        name = "acme/site" if MODE == "other" else "churchcrm/crm"
        version = "5.9.1" if MODE == "patched" else "5.5.0"
        self._send(200, '{\n    "name": "%s",\n    "version": "%s",\n    "type": "project"\n}\n' % (name, version), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
