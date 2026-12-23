#!/usr/bin/env python3
"""Chatwoot direct upload CVE-2026-63765: vuln (4.15.1), patched (4.16.0), vuln_noaccount, other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CHATWOOT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if code != 204 and self.command != "HEAD":
            self.wfile.write(body)

    TOKEN = "PV1D02XzdoEpKahhLLQ76Z-o4fr7-sj6ZWcpXMVdwRPLj9EiTtClUaflDOW9xEXbRHlsJzi8H4FjoN5l4ApLow"
    COOKIE = "_chatwoot_session=pLdMeWAdmAJz9VT23VEQ"

    def do_GET(self):
        if MODE == "other":
            if self.path == "/api":
                return self._send(200, '{"version":"1.0.0","status":"ok"}', "application/json")
            return self._send(404, "Not Found")
        if self.path == "/api":
            version = "4.16.0" if MODE == "patched" else "4.15.1"
            return self._send(200, '{"version":"%s","timestamp":"2026-12-23 00:23:59","queue_services":"ok","data_services":"ok"}' % version, "application/json")
        if self.path == "/app/login":
            page = '<html><head><meta name="csrf-param" content="authenticity_token" />\n<meta name="csrf-token" content="%s" /></head><body></body></html>' % self.TOKEN
            return self._send(200, page, headers={"Set-Cookie": self.COOKIE + "; path=/; HttpOnly; SameSite=Lax"})
        self._send(404, "Not Found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        parts = self.path.strip("/").split("/")
        if MODE == "other" or len(parts) != 7 or parts[:3] != ["api", "v1", "accounts"] or parts[4] != "conversations" or parts[6] != "direct_uploads":
            return self._send(404, "Not Found")
        if self.headers.get("X-CSRF-Token") != self.TOKEN or self.COOKIE not in (self.headers.get("Cookie") or ""):
            return self._send(422, '{"status":422,"error":"Unprocessable Content"}', "application/json")
        if MODE == "patched":
            return self._send(401, '{"errors":["You need to sign in or sign up before continuing."]}', "application/json")
        # vuln: only account 2 exists; vuln_noaccount: none of the probed ids does
        # account 1 is suspended: its 401 is not a sign-in request
        if MODE == "vuln" and parts[3] == "1":
            return self._send(401, '{"error":"Account is suspended"}', "application/json")
        if MODE == "vuln" and parts[3] == "2":
            return self._send(204, "")
        self._send(404, '{"status":404,"error":"Not Found"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
