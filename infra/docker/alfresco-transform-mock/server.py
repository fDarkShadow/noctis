#!/usr/bin/env python3
"""Alfresco Transform Core mock. MODE: vuln (5.1.7), patched524 (no commandOptions, /test open), patched (5.3.0), other."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ALFRESCO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _png(self, width, height):
        return (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + width.to_bytes(4, "big") + height.to_bytes(4, "big")
                + b"\x02\x03\x00\x00\x00\x0f\xd8\xe5\xb7\x00\x00\x00\x00IEND\xaeB`\x82")

    def do_POST(self):
        if self._catchall():
            return
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if MODE == "other":
            return self._send(404, "Not found")
        if self.path == "/test":
            if MODE == "patched":
                return self._send(403, '{"status":403,"message":"Test endpoint is disabled"}', "application/json")
            if "file:///etc/passwd" in data:
                return self._send(200, "root:x:0:0:root:/root:/bin/bash\n", "text/plain")
            return self._send(400, '{"status":400,"message":"Direct Access Url not found."}', "application/json")
        elif self.path == "/transform" and "image/png" in data:
            if MODE == "vuln" and "-resize 7x5!" in data:
                return self._send(200, self._png(7, 5), "image/png")
            return self._send(200, self._png(2, 2), "image/png")
        self._send(400, "Bad request")

    def _catchall(self):
        # Honeypot: the same passwd file for any request.
        if MODE == "catchall":
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self._send(200, "root:x:0:0:root:/root:/bin/bash\n", "text/plain")
            return True
        return False

    def do_GET(self):
        if self._catchall():
            return
        if self.path == "/transform/config" and MODE != "other":
            return self._send(200, '{"transformOptions":{},"transformers":[]}', "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
