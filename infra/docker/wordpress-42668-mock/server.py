#!/usr/bin/env python3
"""Omnisend 1.18.0 / 1.18.1 mock: readme and connect route. MODE: vuln, patched, blocked (route refused), noreadme (readme hidden), backport (old readme, fixed route), other."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
README = "/wp-content/plugins/omnisend-connect/readme.txt"


# "subdir_backport": WordPress under /wordpress, old readme with a fixed connect route.
PREFIX = "/wordpress" if MODE == "subdir_backport" else ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _readme(self):
        version = "1.18.1" if MODE == "patched" else "1.18.0"
        name = "Some Other Plugin" if MODE == "other" else "Email Marketing for WooCommerce by Omnisend"
        return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))

    def do_GET(self):
        if urlsplit(self.path).path == PREFIX + README and MODE != "noreadme":
            return self._readme()
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        url = urlsplit(self.path)
        if url.path != PREFIX + "/" or parse_qs(url.query).get("rest_route") != ["/omnisend-api/v1/connect"]:
            return self._send(404, "Not found")
        if MODE in ("vuln", "noreadme"):
            return self._send(400, '{"code":"omnisend_missing_connect_token","message":"Missing connect token in request."}', "application/json")
        if MODE in ("patched", "backport", "subdir_backport"):
            return self._send(403, '{"code":"omnisend_invalid_connect_token","message":"Connect token is invalid."}', "application/json")
        self._send(401, '{"code":"rest_forbidden"}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
