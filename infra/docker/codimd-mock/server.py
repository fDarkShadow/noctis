#!/usr/bin/env python3
"""CodiMD mock: every reply carries the CodiMD-Version header (CVE-2024-38353).

CODIMD_MODE: vuln (2.5.3) | patched (2.6.2, a later release that refuses anonymous uploads).
CODIMD_MODE patched also refuses anonymous uploads (the version is a later one, no real release does it yet).
MOCK_MODE: (empty) | current (2.6.1) | subpath (served under /codimd) | fork (1.x community fork) | other (not CodiMD)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("CODIMD_MODE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
STORE = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><body>CodiMD-Version 2.5.3 is mentioned here</body></html>")
        if MODE == "subpath" and not self.path.startswith("/codimd/"):
            return self._send(404, "Not found")
        if "/uploads/" in self.path:
            data = STORE.get(self.path.rsplit("/", 1)[1])
            return self._send(404, "Not found") if data is None else self._send(200, data, "image/gif")
        version = "1.6.0" if MODE == "fork" else ("2.6.2" if not VULN else "2.6.1" if MODE == "current" else "2.5.3")
        return self._send(200, "<html><title>CodiMD</title></html>", headers=[("CodiMD-Version", version)])

    do_HEAD = do_GET

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "other" or not self.path.endswith("/uploadimage"):
            return self._send(404, "Not found")
        start = body.find(b"GIF89a")
        if not VULN or start < 0:
            return self._send(403, "Forbidden")
        STORE["upload_0123.gif"] = body[start:body.find(b"\r\n--", start)]
        return self._send(200, '{"link":"http://localhost:3000/uploads/upload_0123.gif"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
