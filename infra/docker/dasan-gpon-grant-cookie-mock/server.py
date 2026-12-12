#!/usr/bin/env python3
"""Dasan GPON ONT sysinfo.cgi cookie authentication bypass mock (no CVE).

DASAN_MODE:
  vuln     /cgi-bin/sysinfo.cgi is served when the request carries the cookie Grant=1, else 401
  patched  the cookie is ignored (always 401)
  open     honeypot: the page is served to everyone
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DASAN_MODE", "patched")
PAGE = ("<html><head><title>System Information</title></head><body>"
        "<span id=\"lbl_version\">V2.0</span></body></html>")


class Handler(BaseHTTPRequestHandler):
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
        if self.path.split("?", 1)[0] != "/cgi-bin/sysinfo.cgi":
            self._send(404, "<html><body>Not Found</body></html>")
            return
        granted = "Grant=1" in self.headers.get("Cookie", "")
        if MODE == "open" or (MODE == "vuln" and granted):
            self._send(200, PAGE)
        else:
            self._send(401, "<html><body>Login required</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
