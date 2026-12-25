#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# vuln: a backup was generated and is left in the web root; patched: no such file; catchall: every URL answers a
# gzip archive; html: every URL answers a login page; other: a gzip file of that name on a host without setup.cgi.
MODE = os.environ.get("UBEE_MODE", "patched")
# 12-byte device header, then the gzip data (layout from the published proof of concept).
ARCHIVE = b"\x00\x00\x32\x26\xff\xa4\x86\xbe\x00\x00\x01\x15" + b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + b"\x00" * 20

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, form):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, ARCHIVE, "application/octet-stream")
        if MODE == "html":
            return self._send(200, "<html><title>Login</title></html>")
        if MODE in ("vuln", "other") and path == "/Configuration_file.cfg":
            return self._send(200, ARCHIVE, "application/octet-stream")
        if MODE != "other" and path == "/cgi-bin/setup.cgi":
            return self._send(200, "<html><title>Login</title></html>")
        self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
