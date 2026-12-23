#!/usr/bin/env python3
"""Kerberos Agent mock for CVE-2026-147670.

KERBEROS147670_MODE: vuln (3.14.3) | patched (3.14.4).
KERBEROS147670_VARIANT: "other" (same /file answer, not a Kerberos Agent),
"old" (releases before 3.6.14: the dashboard answers without a login).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("KERBEROS147670_MODE", "patched") == "vuln"
VARIANT = os.environ.get("KERBEROS147670_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, realm=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if realm:
            self.send_header("WWW-Authenticate", "JWT realm=" + realm)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _refuse(self):
        realm = "other" if VARIANT == "other" else "kerberosio"
        return self._send(401, '{"code":401,"message":"cookie token is empty"}', realm)

    def do_GET(self):
        if self.path == "/api/dashboard":
            if VARIANT == "old":
                return self._send(200, '{"cameraOnline":false,"cloudOnline":"","numberOfRecordings":0}')
            return self._refuse()
        if self.path.startswith("/file/"):
            if VULN or VARIANT == "other":
                return self._send(404, '{"error":"File not found"}')
            return self._refuse()
        return self._send(404, '{"message":"Not found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
