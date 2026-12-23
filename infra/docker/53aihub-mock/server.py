#!/usr/bin/env python3
"""53AIHub health and file preview endpoints (CVE-2026-130591). Modes: vuln, patched, other (generic app, same health shape, plain 404)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("AIHUB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/api/health":
            v = "v0.5.3" if MODE != "patched" else "v0.5.5"
            return self._send(200, '{"code":0,"data":{"build_time":"20261224010422","start_time":"2026-12-24 01:04:22","version":"%s"},"message":"ok"}' % v)
        if MODE != "other" and self.path.startswith(("/api/files/", "/api/file-version/")):
            if MODE == "patched":
                return self._send(401, '{"code":7,"data":null,"message":"unauthorized"}')
            return self._send(404, '{"code":6,"data":null,"message":"not found: record not found"}')
        self._send(404, "404 page not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
