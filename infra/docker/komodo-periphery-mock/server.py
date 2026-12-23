#!/usr/bin/env python3
"""Komodo Periphery GET / and GET /version, CVE-2026-110631.

KOMODO_MODE: vuln (2.3.4), patched (2.4.0), other (a service with a low version on /version
that is not Periphery). Replies copy those of the official images.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("KOMODO_MODE", "patched")
VERSION = os.environ.get("KOMODO_VERSION") or {"vuln": "2.3.4", "patched": "2.4.0"}.get(MODE, "1.0.0")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("content-type", "text/plain; charset=utf-8")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/version":
            return self._send(200, VERSION)
        if self.path == "/" and MODE != "other":
            return self._send(400, "Failed to deserialize query string: missing field `core`")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
