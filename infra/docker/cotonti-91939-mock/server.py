#!/usr/bin/env python3
"""Mock Cotonti 1.0.0 comments widget (CVE-2026-91939).

vuln: a serialized Closure in ci breaks the request, as unserialize() does. patched: allowed_classes=false.
production: vulnerable with display_errors off, the error is a 503.
other: a page that fails on any long ci value.
"""
import base64
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("COTONTI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path != "/index.php" or q.get("e") != ["comments"]:
            return self._send(404, "Not Found")
        try:
            ci = base64.b64decode(q.get("ci", [""])[0])
        except ValueError:
            ci = b""
        breaks = (MODE in ("vuln", "production") and b'O:7:"Closure"' in ci) or (MODE == "other" and len(ci) > 0)
        if breaks:
            if MODE == "production":
                return self._send(503, "<h2>503 Service Unavailable</h2>")
            return self._send(500, "<h2>500 Internal Server Error</h2>")
        self._send(200, '<div id="comments-block" class="block comments-block"><div class="warning">No comments yet</div></div>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
