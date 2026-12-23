#!/usr/bin/env python3
"""SENAITE JSON API (CVE-2026-54569): vuln, patched (401 on update), echo (reflects the request),
vuln500 (plone.jsonapi.core 0.8 answers the TypeError with HTTP 500)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("SENAITE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=utf-8", headers=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/senaite/bika_setup/@@uuid":
            self._send(200, "4e803ec55f1e43bca86fe579e54ace61", "text/plain; charset=utf-8")
        else:
            self._send(404, '{"error_type": "NotFound"}', "application/json")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode("utf-8", "replace")
        if self.path != "/senaite/@@API/update":
            self._send(404, '{"error_type": "NotFound"}', "application/json")
        elif MODE == "patched":
            self._send(401, '{"error_type": "Unauthorized"}', "application/json")
        elif MODE == "echo":
            self._send(200, body, "text/plain")
        else:
            form = parse_qs(body)
            value = form.get("RejectionReasons", [""])[0]
            if (form.get("obj_uid") == ["4e803ec55f1e43bca86fe579e54ace61"]
                    and value == "type('NOCTIS%d' % (1337*7331),(),{})()"):
                self._send(500 if MODE == "vuln500" else 200, '{"_runtime": 0.0023, "message": "\'NOCTIS%d\' object is not iterable", '
                                '"success": false}' % (1337 * 7331), "application/json")
            else:
                self._send(200, '{"success": false, "error": true}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
