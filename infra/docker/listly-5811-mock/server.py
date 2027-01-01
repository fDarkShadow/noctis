#!/usr/bin/env python3
"""Listly <= 2.7 unauthenticated transient deletion mock (CVE-2025-5811). MOCK_MODE: vuln, patched (plugin absent: the
home page), subdir (vulnerable WordPress under /blog), catchall (the plugin's sentence on every URL)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("MOCK_MODE") or os.environ.get("LISTLY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, "Listly: No cached data found.")
        root = "/blog/" if MODE == "subdir" else "/"
        if url.path != root:
            return self._send(404, "Not found")
        if MODE != "patched" and "ListlyDeleteCache" in parse_qs(url.query, keep_blank_values=True):
            return self._send(200, "Listly: No cached data found.")
        self._send(200, "<html><body>Just another WordPress site</body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
