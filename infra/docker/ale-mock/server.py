#!/usr/bin/env python3
"""HPE Analytics and Location Engine login and /api/v1/info (CVE-2026-76708).

MODE: vuln (default password accepted) | patched. VARIANT: "" | open (info served to anyone) | other
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("ALE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("ALE_VARIANT", "")
SESSION = "8F3A2C1D9B7E4F60A1B2C3D4E5F60718"
INFO = '{"Info_result": [{"msg": {"current_mode": "controller", "license_valid": true}, "ts": 1453948738}]}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if VARIANT == "other" or self.path != "/api/v1/info":
            return self._send(404, "Not found")
        if VARIANT == "open" or "JSESSIONID=" + SESSION in self.headers.get("Cookie", ""):
            return self._send(200, INFO, "application/json")
        self._send(401, "Unauthorized")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if VARIANT == "other" or self.path != "/api/j_spring_security_check":
            return self._send(404, "Not found")
        if VULN and form.get("j_username") == ["admin"] and form.get("j_password") == ["welcome123"]:
            cookie = "JSESSIONID=%s; Path=/api/; HttpOnly" % SESSION
            return self._send(302, "", headers=[("Set-Cookie", cookie), ("Location", "/ui/")])
        cookie = "JSESSIONID=00000000000000000000000000000000; Path=/api/; HttpOnly"
        self._send(302, "", headers=[("Set-Cookie", cookie), ("Location", "/ui/login?error")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
