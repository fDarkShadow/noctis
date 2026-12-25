#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# vuln: check.cgi reads any path; patched: it refuses paths outside its folder; everywhere: every URL answers
# /etc/passwd; echo: repeats the request; other: another product.
MODE = os.environ.get("JVC_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\n"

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
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, unquote(self.path))
        if MODE == "everywhere":
            return self._send(200, PASSWD, "text/plain")
        if MODE == "vuln" and url.path == "/cgi-bin/check.cgi":
            f = parse_qs(url.query).get("file", [""])[0]
            return self._send(200, PASSWD if f.endswith("../etc/passwd") else "", "text/plain")
        if MODE == "patched" and url.path == "/cgi-bin/check.cgi":
            return self._send(200, "Invalid file", "text/plain")
        self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
