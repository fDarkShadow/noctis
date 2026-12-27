#!/usr/bin/env python3
"""Habitica mock (CVE-2024-53272).

HABITICA_MODE     vuln (5.28.4) | patched (5.28.5)
HABITICA_VARIANT  other   another application announcing an old version on the same API path
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("HABITICA_MODE") == "vuln"
OTHER = os.environ.get("HABITICA_VARIANT") == "other"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            title = "Task Board" if OTHER else "Habitica - Gamify Your Life"
            self._send(200, f"<!DOCTYPE html><html><head><title>{title}</title></head><body></body></html>")
        elif path == "/api/v3/status":
            version = "5.28.4" if VULN or OTHER else "5.28.5"
            self._send(200, '{"success":true,"data":{"status":"up"},"appVersion":"%s"}' % version, "application/json")
        else:
            self._send(404, "Not Found")

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
