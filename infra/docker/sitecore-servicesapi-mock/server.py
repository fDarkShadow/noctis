#!/usr/bin/env python3
"""Sitecore Item Service login: sitecore\\ServicesAPI with its fixed password (CVE-2025-34509)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

# vuln | patched | open (accepts any account) | other (no such API)
MODE = os.environ.get("SITECORE_API_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookie=False):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        if cookie:
            self.send_header("Set-Cookie", "SC_ANALYTICS_GLOBAL_COOKIE=0; path=/")
            self.send_header("Set-Cookie", ".AspNet.Cookies=mockcookievalue; path=/; HttpOnly")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other" or self.path != "/sitecore/api/ssc/auth/login":
            return self._send(404, "Not found")
        try:
            data = json.loads(raw)
        except ValueError:
            return self._send(400, "Bad request")
        known = data.get("username") == "ServicesAPI" and data.get("password") == "b"
        if MODE == "open" or (MODE == "vuln" and known and data.get("domain") == "sitecore"):
            return self._send(200, "", cookie=True)
        return self._send(403, '{"Message":"Authorization has been denied for this request."}')

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
