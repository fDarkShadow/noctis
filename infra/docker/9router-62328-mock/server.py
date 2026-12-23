#!/usr/bin/env python3
"""9Router 0.4.41 / 0.4.45 (CVE-2026-62328), replies copied from the npm builds.

MOCK_VARIANT: other (another product), nologin (dashboard login disabled: every route is open).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ROUTER_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        open_all = VARIANT == "nologin"
        if VARIANT == "other":
            self._send(200, "<html><head><title>Router</title></head></html>")
        elif path == "/login":
            self._send(200, "<!DOCTYPE html><html><head><title>9Router - AI Infrastructure Management</title></head></html>")
        elif path == "/api/version":
            current = "0.4.41" if MODE == "vuln" else "0.4.45"
            self._send(200, '{"currentVersion":"%s","latestVersion":"0.6.5","hasUpdate":true}' % current, "application/json")
        elif path == "/api/settings" and open_all:
            self._send(200, '{"requireLogin":false}', "application/json")
        elif path == "/api/usage/request-details" and (MODE == "vuln" or open_all):
            self._send(200, '{"details":[],"pagination":{"page":999999999,"pageSize":1,"totalItems":3,"totalPages":3,"hasNext":false,"hasPrev":true}}', "application/json")
        elif path.startswith("/api/"):
            self._send(401, '{"error":"Unauthorized"}', "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
