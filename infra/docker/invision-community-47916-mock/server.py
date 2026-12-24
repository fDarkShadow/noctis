#!/usr/bin/env python3
"""Invision Community theme editor mock (CVE-2025-47916).

INVISION_MODE: vuln (5.0.6, evaluates the probe expression), patched (5.0.7, refuses), echo (a page
that reflects the request body).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("INVISION_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, "<title>Community</title>")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = parse_qs(body)
        if MODE == "echo":
            self._send(200, body + form.get("content", [""])[0])
            return
        probe = re.match(r"""^\{expression="die\('NOCTIS'\.\((\d+)\*(\d+)\)\.'END'\)"\}$""",
                         form.get("content", [""])[0])
        if MODE == "vuln" and form.get("do") == ["customCss"] and probe:
            self._send(200, "NOCTIS%dEND" % (int(probe[1]) * int(probe[2])))
        else:
            self._send(403, "Sorry, there is a problem")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
