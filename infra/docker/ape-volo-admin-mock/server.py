#!/usr/bin/env python3
"""ape-volo-admin visit statistics behind the JWT bearer login.

APEVOLO_MODE is vuln / patched / other (a catch-all site answering every request alike).
"""
import base64
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("APEVOLO_MODE", "patched")
KEY = b"5ixKD0BkJxYYroZTvdPs3w9NWRoiUacN" if MODE == "vuln" else b"noctis-patched-key-00000000000000"


def signed(header):
    parts = (header or "").removeprefix("Bearer ").split(".")
    if len(parts) != 3:
        return False
    mac = hmac.new(KEY, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()
    return hmac.compare_digest(base64.urlsafe_b64encode(mac).rstrip(b"=").decode(), parts[2])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json;charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        stats = '{"dateList":["2026-12-23"],"operateList":[0],"exceptionList":[0]}'
        if MODE == "other":
            return self._send(200, stats)
        if self.path != "/operateLog/visitTrend?days=1":
            return self._send(404, "{}")
        if signed(self.headers.get("Authorization")):
            return self._send(200, stats)
        return self._send(401, '{"status":401,"message":"unauthorized"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
