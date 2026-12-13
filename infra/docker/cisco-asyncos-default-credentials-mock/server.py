#!/usr/bin/env python3
"""Cisco AsyncOS (ESA / WSA / SMA) web login mock — GET /login, POST /login, GET /monitor/user_report.

ASYNCOS_MODE:
  vuln     admin/ironport logs in: the reply sets an "authenticated" cookie that opens /monitor/user_report
  patched  default password changed (every login the scanner builds is refused, no authenticated cookie)
  always   every login succeeds and /monitor/user_report is served to any client (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl

from mocklib import serve

MODE = os.environ.get("ASYNCOS_MODE", "patched")
REPORT = ("<html><body>System Status <span>Logged in as admin</span> "
          "<a href=\"/logout?action=Logout\">action=Logout</a></body></html>")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/login":
            return self._send(200, "<html><title>Login</title></html>", [("Set-Cookie", "session=sess1; path=/; HttpOnly")])
        if self.path == "/monitor/user_report":
            if MODE == "always" or "authenticated=ok1" in self.headers.get("Cookie", ""):
                return self._send(200, REPORT)
            return self._send(302, "", [("Location", "/login")])
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = dict(parse_qsl(self.rfile.read(n).decode(), keep_blank_values=True))
        if self.path != "/login":
            return self._send(404, "Not found")
        ok = MODE == "always" or (MODE == "vuln" and form.get("username") == "admin" and form.get("password") == "ironport")
        if ok:
            self._send(200, "authenticated", [("Set-Cookie", "authenticated=ok1; path=/; HttpOnly")])
        else:
            self._send(200, "<html>Login failed</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
