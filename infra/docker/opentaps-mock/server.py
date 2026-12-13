#!/usr/bin/env python3
"""Opentaps ERP + CRM mock (/webtools/control/login only).

OPENTAPS_MODE: vuln (DemoCustomer/ofbiz is still a valid account) |
patched (demo accounts removed: every login fails) |
blanket (honeypot: every login shows the welcome banner)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OPENTAPS_MODE", "patched")
LOGIN = "<html><body><form method=post><input name=USERNAME><input name=PASSWORD></form>Login</body></html>"
WELCOME = "<html><body>Welcome&nbsp;Demo Customer <a href=\"/webtools/control/logout\">Logout</a></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache-Coyote/1.1"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace") if n else ""
        if urlsplit(self.path).path != "/webtools/control/login":
            return self._send(404, "Not found")
        q = parse_qs(raw, keep_blank_values=True)
        u = (q.get("USERNAME") or [""])[0]
        p = (q.get("PASSWORD") or [""])[0]
        if MODE == "blanket" or (MODE == "vuln" and (u, p) == ("DemoCustomer", "ofbiz")):
            return self._send(200, WELCOME)
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
