#!/usr/bin/env python3
"""Misaka Danmu Server mock: the audit session counters."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MISAKA_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
JSON = "application/json"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if VARIANT == "other":
            return self._send(200, '{"total":0,"active":0}', JSON)
        if self.command == "GET" and self.path == "/api/ui/audit/session-stats":
            if VULN:
                return self._send(200, '{"totalSessions":1,"activeSessions":1}', JSON)
            return self._send(401, '{"detail":"Could not validate credentials"}', JSON)
        self._send(404, "Not found")

    do_GET = do_POST = do_PUT = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
