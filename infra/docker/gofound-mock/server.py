#!/usr/bin/env python3
"""GoFound API mock (CVE-2026-120444).

GOFOUND_MODE: vuln (no auth, traversal accepted) | vuln11 (1.1.x, nil pointer on unknown names) | patched (names with ".." rejected) |
auth (Basic auth on /api) | other (another service).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GOFOUND_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(404, '{"detail":"Not Found"}')
        if MODE == "auth":
            return self._send(401, "", [("Www-Authenticate", 'Basic realm="Authorization Required"')])
        if url.path == "/api/":
            return self._send(200, '{"state":true,"message":"success","data":"Welcome to GoFound"}')
        if url.path == "/api/db/drop":
            name = parse_qs(url.query).get("database", [""])[0]
            if not name:
                return self._send(200, '{"state":false,"message":"database is empty"}')
            if MODE == "patched" and ".." in name:
                return self._send(200, '{"state":false,"message":"invalid database name"}')
            if MODE == "vuln11":
                return self._send(200, '{"state":false,"message":"runtime error: invalid memory address or nil pointer dereference"}')
            return self._send(200, '{"state":false,"message":"数据库不存在"}')
        return self._send(404, "404 page not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
