#!/usr/bin/env python3
"""Apartment Visitors Management System forgot-password mock (CVE-2026-39111).

AVMS_MODE: vuln (boolean injection), patched (prepared statement), redirect_all (every POST redirects),
other (another application on the same path). AVMS_PREFIX: directory the application lives under."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("AVMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    PREFIX = os.environ.get("AVMS_PREFIX", "")
    FORM = "<html><head><title>AVMS Forgot Password</title></head><body>%s<form method=post></form></body></html>"

    def do_GET(self):
        if self.path != self.PREFIX + "/forgot-password.php":
            self._send(404, "Not found")
        elif MODE == "other":
            self._send(200, "<html><title>Forgot Password</title></html>")
        else:
            self._send(200, self.FORM % "")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if self.path != self.PREFIX + "/forgot-password.php":
            self._send(404, "Not found")
            return
        email = parse_qs(data).get("email", [""])[0]
        true_condition = MODE == "vuln" and email.startswith("' OR 1337*3=4011")
        if true_condition or MODE == "redirect_all":
            self._send(302, "", headers=[("Location", "resetpassword.php")])
        else:
            self._send(200, self.FORM % "Invalid Details. Please try again.")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
