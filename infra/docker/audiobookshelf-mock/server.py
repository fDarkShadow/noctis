#!/usr/bin/env python3
"""Audiobookshelf mock (CVE-2025-25205).

AUDIOBOOKSHELF_MODE: vuln (cover pattern matched against the whole URL), patched (matched against the
path only), subfolder (vulnerable, reachable under /audiobookshelf/ only), catchall (every API
request answers like a bypass), other (another product).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AUDIOBOOKSHELF_MODE", "patched")
VERSION = "2.19.0" if MODE in ("vuln", "subfolder") else "2.19.1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path.removeprefix("/audiobookshelf")
        if MODE == "other" or (MODE == "subfolder" and not url.path.startswith("/audiobookshelf/")):
            self._send(404, "Not found", "text/plain")
        elif path == "/status":
            self._send(200, json.dumps({"app": "audiobookshelf", "serverVersion": VERSION, "isInit": True},
                                       separators=(",", ":")))
        elif path == "/api/search/chapters":
            target = self.path if MODE in ("vuln", "subfolder") else path
            anonymous = MODE == "catchall" or re.search(r"/api/items/[^/]+/cover", target)
            if anonymous and "asin" in parse_qs(url.query):
                self._send(200, '{"error":"Invalid ASIN"}')
            else:
                self._send(401, "Unauthorized", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
