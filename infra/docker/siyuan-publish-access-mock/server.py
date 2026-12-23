#!/usr/bin/env python3
"""SiYuan publish port (CVE-2026-68584), replies copied from b3log/siyuan 3.7.2 and 3.7.3.
SIYUAN_MODE: vuln, patched, admin (open administrator port: the admin call succeeds), catchall (every POST answers success)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SIYUAN_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "404 page not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        ok = '{"code":0,"msg":"","data":""}'
        if MODE == "catchall":
            return self._send(200, ok, "application/json")
        if self.path == "/api/filetree/getPublishAccess":
            return self._send(200, ok, "application/json") if MODE == "admin" else self._send(403)
        if self.path == "/api/block/getHeadingChildrenDOM":
            block = str(json.loads(body or b"{}").get("id", ""))
            if MODE == "patched":
                missing = {"code": -1, "msg": "Content block with id [" + block + "] not found", "data": None}
                return self._send(200, json.dumps(missing), "application/json")
            return self._send(200, ok, "application/json")
        self._send(404, "404 page not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
