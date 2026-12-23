#!/usr/bin/env python3
"""Apartment Visitors Management System login and forgot-password mock (CVE-2026-39109, CVE-2026-39110).

AVMS_MODE: vuln (both injections), patched (prepared statements), slow (every POST is slow), redirect_all (every
POST redirects), other (another application on the same paths). AVMS_PREFIX: application directory."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("AVMS_MODE", "patched")
PREFIX = os.environ.get("AVMS_PREFIX", "")
PAGES = {
    "/index.php": ("AVMS Login", "Invalid Details."),
    "/forgot-password.php": ("AVMS Forgot Password", "Invalid Details. Please try again."),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self):
        if not self.path.startswith(PREFIX):
            return None
        return PAGES.get(self.path[len(PREFIX):])

    def _form(self, title, msg):
        if MODE == "other":
            title = "Sign in"
        return "<html><head><title>%s</title></head><body>%s<form method=post></form></body></html>" % (title, msg)

    def do_GET(self):
        page = self._page()
        if page is None:
            self._send(404, "Not found")
        else:
            self._send(200, self._form(page[0], ""))

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        page = self._page()
        if page is None:
            self._send(404, "Not found")
            return
        fields = {k: v[0] for k, v in parse_qs(data).items()}
        if MODE == "redirect_all":
            self._send(302, "", [("Location", "resetpassword.php")])
            return
        if MODE == "slow":
            time.sleep(4.5)
        elif MODE == "vuln" and self.path.endswith("/index.php"):
            delay = re.match(r"' OR SLEEP\((\d)\)#$", fields.get("username", ""))
            if delay:
                time.sleep(int(delay.group(1)))
        elif MODE == "vuln" and fields.get("contactno", "").startswith("' OR 1337*3=4011"):
            self._send(302, "", [("Location", "resetpassword.php")])
            return
        self._send(200, self._form(page[0], page[1]))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
