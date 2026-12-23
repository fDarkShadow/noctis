#!/usr/bin/env python3
"""ScadaBR 1.2 mock: login page and the unauthenticated HTTP receiver (/ScadaBR/httpds).

SCADABR_MODE=vuln answers the receiver like the real servlet; patched demands a login.
"""
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("SCADABR_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("SCADABR_TITLE", "ScadaBR 1.2")
META = '<meta name="DESCRIPTION" content="ScadaBR Software"/>' if "SCADABR_NOMETA" not in os.environ else ""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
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
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/ScadaBR/login.htm":
            self._send(200, f"<html><head><title>\n    {PRODUCT}\n    \n  </title>{META}</head><body></body></html>")
        elif url.path == "/ScadaBR/httpds":
            if not VULN:
                self._send(302, "", headers=[("Location", "/ScadaBR/login.htm")])
                return
            keys = parse_qs(url.query, keep_blank_values=True)
            body = "".join(f"Unconsumed key: {k}\r\n" for k in keys if not k.startswith("__"))
            self._send(200, body, "text/plain")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
