#!/usr/bin/env python3
"""Server-rendered Qwik application (CVE-2026-27971).

QWIK_MODE     vuln (1.19.0) | patched (1.19.1)
QWIK_VERSION  overrides the announced version
QWIK_VARIANT  "" | docs (a page that only quotes the attribute in escaped text)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("QWIK_MODE", "patched")
VERSION = os.environ.get("QWIK_VERSION") or ("1.19.0" if MODE == "vuln" else "1.19.1")
VARIANT = os.environ.get("QWIK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path != "/":
            return self._send(404, "Not found")
        if VARIANT == "docs":
            return self._send(200, '<!DOCTYPE html><html><body><pre>&lt;html q:container="paused" '
                                   'q:version="1.19.0"&gt;</pre> q:version="1.19.0"</body></html>')
        self._send(200, '<!DOCTYPE html><html q:container="paused" q:version="%s" q:render="ssr" '
                        'q:base="/build/" q:manifest-hash="abc123" q:instance="x1"><body>app</body></html>' % VERSION)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
