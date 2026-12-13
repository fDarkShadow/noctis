#!/usr/bin/env python3
"""ZyXEL ZyWALL RomPager web configurator default password mock (no CVE).

ZYWALL_MODE:
  vuln     the default password logs in (303 to rpSys.html), others get the login page again
  patched  every login is refused
  open     honeypot: every login is redirected to rpSys.html
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ZYWALL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "RomPager/4.07 UPnP/1.0"

    def _send(self, code, body, location=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, "<html><body>ZyXEL login</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("latin-1")
        if urlsplit(self.path).path == "/Forms/rpAuth_1":
            pw = dict(parse_qsl(body, keep_blank_values=True)).get("LoginPassword", "")
            if MODE == "open" or (MODE == "vuln" and pw == "ZyXEL ZyWALL Series"):
                self._send(303, "", "/rpSys.html")
            else:
                self._send(200, "<html><body>ZyXEL login failed</body></html>")
            return
        self._send(404, "<html><body>Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
