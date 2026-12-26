#!/usr/bin/env python3
"""Pantera CRM mock (CVE-2024-40530).

MOCK_MODE: vuln (/dev trusts X-Forwarded-For), patched (header ignored), open (/dev shown to everyone),
echo (catch-all page repeating the request headers).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
TOOLS = "<html><title>Developer</title><a href='/dev/db'>DB Browser</a></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, "<pre>%s</pre>" % str(self.headers).replace("<", "&lt;"))
        if urlsplit(self.path).path != "/dev":
            return self._send(404, "Not found")
        if MODE == "open" or (MODE == "vuln" and self.headers.get("X-Forwarded-For") == "127.0.0.1"):
            return self._send(200, TOOLS)
        return self._send(403, "Forbidden")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
