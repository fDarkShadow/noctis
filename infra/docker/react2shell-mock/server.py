#!/usr/bin/env python3
"""Next.js App Router mock for CVE-2025-55182.

REACT2SHELL_MODE: vuln     — evaluates the payload's multiplication and answers
                             303 with x-action-redirect, like React 19.2.0
                  patched  — the Server Function call fails (404)
                  redirect — vuln, behind a middleware redirect of / to /en
                  reflect  — not React: echoes the request body back
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("REACT2SHELL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", "text/x-component")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, "<html><body>app</body></html>", {"X-Powered-By": "Next.js"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(length, 65536)).decode("utf-8", "replace")
        if MODE == "reflect":
            self._send(200, body, {"X-Echo": " ".join(body.split())[:4000]})
            return
        if not self.headers.get("Next-Action"):
            self.do_GET()
            return
        if MODE == "redirect" and self.path == "/":
            self._send(307, "", {"Location": "http://localhost:3000/en"})
            return
        m = re.search(r'"_prefix":"var r=(\d{1,9})\*(\d{1,9});', body)
        if (MODE in ("vuln", "redirect") and m and '"$1:__proto__:then"' in body
                and "$1:constructor:constructor" in body and '"$@0"' in body):
            product = int(m.group(1)) * int(m.group(2))
            self._send(303, "0:{}\n", {"x-action-redirect": f"/noctis-probe?r={product};push"})
            return
        self._send(404, "Server action not found.")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
