#!/usr/bin/env python3
"""Inim SmartLAN web.cgi mock — cookie-based default credentials.

INIM_MODE
  vuln     cookie user=admin;pass=pass;code=9999 is accepted (200 "ok"); anything else answers 200 "no auth"
  patched  every cookie is refused with 200 "no auth"
  anyok    every request is accepted (the control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("INIM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n).decode(errors="replace")
        if self.path != "/cgi-bin/web.cgi" or "mod=testemail" not in data:
            self._send(404, "Not found")
            return
        cookie = self.headers.get("Cookie") or ""
        good = "user=admin;pass=pass;code=9999" in cookie.replace(" ", "")
        if MODE == "anyok" or (MODE == "vuln" and good):
            self._send(200, "<result>ok</result>")
        else:
            self._send(200, "no auth")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
