#!/usr/bin/env python3
"""Camunda CVE-2026-77226 mock: the Admin page with its two cookies and the first-run setup endpoint.

CAM_MODE=vuln runs the request validation (setup open), patched refuses the call. No account is ever created.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("CAM_MODE", "patched") == "vuln"
SESSION = "1969C710CD8D8BCFA2129A7CBD3A467A"
TOKEN = "3D3A2ACF78F04570516621D52D46E58D"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", cookies=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/camunda/app/admin/default/":
            cookies = [f"JSESSIONID={SESSION}; Path=/; HttpOnly", f"XSRF-TOKEN={TOKEN};Path=/camunda;SameSite=Lax"]
            # an open setup redirects to the setup page, without a body
            self._send(302 if VULN else 200, "" if VULN else "<title>Camunda Admin</title>", "text/html", cookies)
        else:
            self._send(404, "{}")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        cookie = self.headers.get("Cookie") or ""
        if self.path != "/camunda/api/admin/setup/default/user/create":
            self._send(404, "{}")
        elif SESSION not in cookie or self.headers.get("X-XSRF-TOKEN") != TOKEN:
            self._send(403, '{"status":403,"error":"Forbidden"}')
        elif not VULN:
            self._send(403, '{"type":"InvalidRequestException","message":"Setup action not available"}')
        else:
            self._send(400, '{"type":"InvalidRequestException","message":"request object must provide profile '
                       'information with valid id."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
