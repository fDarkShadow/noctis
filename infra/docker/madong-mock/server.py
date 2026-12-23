#!/usr/bin/env python3
"""madong-admin-saas platform API (CVE-2026-120446), replies copied from the real application before and after the fix.
MADONG_MODE: vuln, patched, notinstalled (install check refuses every API), catchall (every path answers success)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MADONG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, '{"code":0,"msg":"ok","data":[]}')
        if MODE == "notinstalled":
            return self._send(200, '{"code":-1,"msg":"system not installed","data":null}')
        if not self.path.startswith("/platformapi/tenant/account/"):
            return self._send(404, "404 not found", "text/html")
        if MODE == "vuln":
            return self._send(200, '{"code":400,"msg":"\\u79df\\u6237\\u4e0d\\u5b58\\u5728","data":[]}')
        self._send(401, '{"code":401,"msg":"\\u672a\\u7ecf\\u6388\\u6743","data":[]}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
