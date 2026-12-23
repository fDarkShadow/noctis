#!/usr/bin/env python3
"""Mock of the Prime Mover readme (CVE-2026-115806).

PRIMEMOVER_MODE: vuln (2.2.1), patched (2.2.2), other (a site without the plugin)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PRIMEMOVER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE != "other" and path == "/wp-content/plugins/prime-mover/readme.txt":
            version = "2.2.2" if MODE == "patched" else "2.2.1"
            return self._send(200, "=== Prime Mover - Backup and Migration ===\r\nContributors: x\r\nStable tag: %s\r\n" % version,
                              "text/plain")
        if path == "/":
            return self._send(200, "<html><body>WordPress</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
