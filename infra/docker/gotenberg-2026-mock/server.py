#!/usr/bin/env python3
"""Gotenberg metadata write: 8.30.1 (vuln) and 8.31.0 (patched), replies copied from the real images.
GOTENBERG_VARIANT=auth answers 401 everywhere; =reject fails every injected expression."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from mocklib import serve

VULN = os.environ.get("GOTENBERG_MODE", "patched") == "vuln"
VARIANT = os.environ.get("GOTENBERG_VARIANT", "")
PDF = b"%PDF-1.4\n%mock\n%%EOF\n"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not Found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if VARIANT == "auth":
            return self._send(401, "Unauthorized")
        if self.path != "/forms/pdfengines/metadata/write":
            return self._send(404, "Not Found")
        m = re.search(r'name="metadata"\r\n\r\n(.*?)\r\n--', data, re.S)
        if not m or "%PDF" not in data:
            return self._send(400, "Invalid form data")
        try:
            keys = list(json.loads(m.group(1)))
        except ValueError:
            return self._send(400, "Invalid form data")
        bad = [k for k in keys if any(c in k for c in "\r\n\0")]
        if bad:
            if not VULN:
                return self._send(400, "At least one PDF engine cannot process the requested metadata")
            expr = re.search(r"\n-if\n(\d+)\*(\d+)==(\d+)\n", bad[0])
            if VARIANT == "reject" or not expr or int(expr[1]) * int(expr[2]) != int(expr[3]):
                return self._send(500, "Internal Server Error")
        self._send(200, PDF, "application/pdf")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
