#!/usr/bin/env python3
"""DeepCode SPA catch-all mock (CVE-2026-32847). Modes: vuln, windows,
patched (containment check: falls back to index.html), other (a different
product that returns the system file)."""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("DEEPCODE_MODE", "patched")
TITLE = "Other app" if MODE == "other" else "DeepCode - AI-Powered Code Generation"
INDEX = "<!doctype html><html><head><title>%s</title></head><body></body></html>" % TITLE
DIST = "/app/new_ui/frontend/dist"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, body, ct):
        body = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        full = unquote(self.path.split("?", 1)[0])[1:]
        target = posixpath.normpath(posixpath.join(DIST, full))
        if MODE in ("vuln", "other") and target == "/etc/passwd":
            return self._send("root:x:0:0:root:/root:/bin/sh\n", "text/plain; charset=utf-8")
        if MODE == "windows" and target == "/windows/win.ini":
            return self._send("; for 16-bit app support\r\n[fonts]\r\n", "text/plain; charset=utf-8")
        return self._send(INDEX, "text/html; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
