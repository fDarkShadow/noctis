#!/usr/bin/env python3
"""OpenNMS GET /rest/info (CVE-2026-111235): a lower-case method skips the authorization rules.

ONMS_MODE: vuln, patched (401 for any method), open (anyone may GET: not this flaw), other (not OpenNMS).
ONMS_PREFIX: application path (default /opennms).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ONMS_MODE", "patched")
PREFIX = os.environ.get("ONMS_PREFIX", "/opennms")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_one_request(self):
        self.raw_requestline = self.rfile.readline(65537)
        if not self.raw_requestline or not self.parse_request():
            return
        if self.path != PREFIX + "/rest/info":
            return self._send(404, "Not found", "text/plain")
        if MODE == "open" or MODE in ("vuln", "other") and self.command != "GET":
            name = "someapp" if MODE == "other" else "opennms"
            return self._send(200, '{"displayVersion":"36.0.4","version":"36.0.4","packageName":"%s"}' % name)
        self._send(401, "Unauthorized", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
