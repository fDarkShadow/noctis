#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# F Prime GDS. vuln = open web API, patched = behind an authenticating reverse proxy,
# other = unrelated server answering /upload/destination.

MODE = os.environ.get("FPRIME_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "patched":
            return self._send(401, "Authorization required", headers={"WWW-Authenticate": "Basic realm=gds"})
        if self.path == "/":
            title = "<!-- the F prime webified GUI layer -->" if MODE == "vuln" else "Files"
            return self._send(200, "<!--\n" + title + "\n--><!doctype html><html></html>")
        if self.path == "/upload/destination":
            return self._send(200, '{"destination": "/"}\n', "application/json")
        if self.path == "/upload/files":
            return self._send(200, '{"files": [], "running": true}\n', "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
