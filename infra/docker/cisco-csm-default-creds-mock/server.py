#!/usr/bin/env python3
"""Cisco Content Security Management appliance default web account mock (no CVE).

CSM_MODE:
  vuln     admin/ironport logs in (authenticated cookie), /services/system_status needs that cookie
  patched  default password changed: every login fails, no authenticated cookie
  always   a login of any account succeeds and /services/system_status is served to everybody (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("CSM_MODE", "patched")
LOGIN = "<html><head><title>Cisco IronPort Content Security Management</title></head><body><form action=\"/login\"></form></body></html>"
STATUS = "<html><body>System Status<br>Logged in as admin <a href=\"/logout?action=Logout\">action=Logout</a></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookies=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/login":
            self._send(200, LOGIN, ["session=s%d; path=/" % 1234])
        elif path == "/services/system_status":
            if MODE == "always" or ("authenticated=ok" in self.headers.get("Cookie", "") and MODE == "vuln"):
                self._send(200, STATUS)
            else:
                self._send(302, "Found")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if self.path.split("?")[0] != "/login":
            return self._send(404, "Not found")
        u = form.get("username", [""])[0]
        p = form.get("password", [""])[0]
        if MODE == "always" or (MODE == "vuln" and u == "admin" and p == "ironport"):
            self._send(200, "{}", ["authenticated=ok; path=/"])
        else:
            self._send(200, "login failed")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
