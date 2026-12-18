#!/usr/bin/env python3
"""Liferay Portal / DXP detected mock (no CVE).

LIFERAYDET_MODE
  vuln     /web/guest answers 200 with a Liferay-Portal header
  vuln2    / answers 302 with X-Liferay-Request only
  vuln3    /Liferay/web/guest answers 200 with a Liferay-Portal header
  patched  no Liferay header anywhere (plain 200 on / and /web/guest)
  partial  Liferay-Portal header on a 404 reply (must not be reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LIFERAYDET_MODE", "patched")
LP = "Liferay Community Edition Portal 7.4.3.12 GA12 (Judson / Build 7403 / May 4, 2023)"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, headers=None):
        body = b"<html><body>page</body></html>"
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "vuln" and path == "/web/guest":
            return self._send(200, {"Liferay-Portal": LP})
        if MODE == "vuln2" and path == "/":
            return self._send(302, {"X-Liferay-Request": "1", "Location": "/web/guest"})
        if MODE == "vuln3" and path == "/Liferay/web/guest":
            return self._send(200, {"Liferay-Portal": LP})
        if MODE == "partial":
            return self._send(404, {"Liferay-Portal": LP})
        if MODE == "patched" and path in ("/", "/web/guest"):
            return self._send(200)
        self._send(404)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
