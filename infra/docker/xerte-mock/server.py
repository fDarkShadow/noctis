#!/usr/bin/env python3
"""Xerte Online Toolkits template import mock (CVE-2026-32985).

XERTE_MODE: vuln (no session check: a non-ZIP part gets the media type and the ZIP-only message),
patched (session check first), echo (a page that reflects the request body: not Xerte).
"""
import os
import re
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("XERTE_MODE", "patched")
PATH = os.environ.get("XERTE_PREFIX", "") + "/website_code/php/import/import.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if MODE == "echo":
            return self._send(200, "<pre>" + escape(body) + "</pre>")
        if self.path != PATH:
            return self._send(404, "Not found")
        if MODE != "vuln":
            return self._send(200, "Session is invalid or expired")
        part = re.search(r'name="filenameuploaded"; filename="([^"]+)"\r\nContent-Type: ([^\r\n]+)', body)
        if not part:
            return self._send(200, "Import failed with a generic error. Is the file too large?<br/>****")
        if part.group(1).endswith("zip"):
            return self._send(500, "not modelled")
        self._send(200, escape(part.group(2)) + "<Br>You can only import zip files.****")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
