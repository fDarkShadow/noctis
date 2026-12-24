#!/usr/bin/env python3
"""Rowboat PUT /api/uploads/<id>: vuln fails to write an over-long name, patched wants a session; other/catchall controls."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ROWBOAT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _drain(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        title = "Another app" if MODE == "other" else "RowBoat labs"
        self._send(200, "<html><head><title>%s</title></head><body></body></html>" % title, "text/html")

    def do_PUT(self):
        self._drain()
        if MODE != "catchall" and not self.path.startswith("/api/uploads/"):
            self._send(404, "Not found", "text/plain")
        elif MODE == "patched":
            self._send(401, '{"error":"Unauthorized"}')
        elif len(self.path.rsplit("/", 1)[1]) > 255:
            self._send(500, '{"error":"Failed to save file"}')
        else:
            self._send(200, '{"success":true}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
