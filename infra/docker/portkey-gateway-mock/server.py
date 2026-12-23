#!/usr/bin/env python3
"""Portkey AI Gateway / and /log/stream (CVE-2026-156320).

PORTKEY_MODE:    vuln (1.15.2) | patched (admin token required)
PORTKEY_VARIANT: "" | other (an event stream on another product)"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("PORTKEY_MODE", "patched") == "vuln"
VARIANT = os.environ.get("PORTKEY_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self._send(200, "Hello" if VARIANT == "other" else "AI Gateway says hey!")
        elif self.path == "/log/stream" and VULN:
            self._send(200, "event: connected\ndata: 1798000000000\n\n", "text/event-stream")
        elif self.path == "/log/stream":
            self._send(401, '{"status":"failure","message":"Unauthorized"}', "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
