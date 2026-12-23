#!/usr/bin/env python3
"""Tugtainer Agent mock for CVE-2026-55494.

TUG_MODE: vuln (1.30.3, no AGENT_SECRET), patched (1.30.4, unsigned requests rejected), other (another API).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("TUG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, '"OK"', "application/json")
        if self.path == "/api/openapi.json":
            return self._send(200, '{"openapi":"3.1.0","paths":{"/public/access":{},"/container/list":{}}}',
                              "application/json")
        if self.path == "/api/public/access":
            if MODE == "vuln":
                return self._send(200, '"OK"', "application/json")
            return self._send(401, '{"detail":"AGENT_SECRET is not set, cannot verify request signature"}',
                              "application/json")
        self._send(404, '{"detail":"Not Found"}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
