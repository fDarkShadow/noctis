#!/usr/bin/env python3
"""Sangfor Behavior Management System /src/sangforindex for CVE-2023-7307.

MODE: vuln (fetches external entities) | patched (ignores the DTD)."""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("SANGFOR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != "/src/sangforindex":
            return self._send(404, "Not found")
        entity = re.search(r'<!ENTITY\s+\w+\s+SYSTEM\s+"(http://[^"]+)"', body)
        if MODE == "vuln" and entity:
            try:
                urllib.request.urlopen(entity.group(1), timeout=5).read()
            except OSError:
                pass
        return self._send(200, "<response/>", "text/xml")

    def do_GET(self):
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
