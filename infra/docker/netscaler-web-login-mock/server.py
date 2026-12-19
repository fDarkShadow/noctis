#!/usr/bin/env python3
"""NetScaler web login mock — GET /ws/login.pl.

NSWL_MODE:
  vuln     username nsroot / password ns-admin-pw gets the ns1 and ns2 session cookies, any other login a login page
  patched  no login succeeds (the supplied account was removed)
  always   every request sets the ns1 and ns2 cookies (the wrong-password control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl

from mocklib import serve

MODE = os.environ.get("NSWL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def do_GET(self):
        u = urlsplit(self.path)
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        ok = u.path == "/ws/login.pl" and (
            MODE == "always" or (MODE == "vuln" and q.get("username") == "nsroot" and q.get("password") == "ns-admin-pw"))
        body = b"<html>NetScaler statistics</html>" if ok else b"<html><title>Citrix Login</title></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if ok:
            self.send_header("Set-Cookie", "ns1=abc123; path=/")
            self.send_header("Set-Cookie", "ns2=def456; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
