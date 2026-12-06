#!/usr/bin/env python3
"""OneOrZero AIMS mock — CVE-2011-4215 (forged oozimsrememberme cookie).

ONEORZERO_MODE:
  vuln     the forged administrator cookie redirects to ?controller=launch (QoD 75).
  patched  cookie not trusted — the login page is always served.
  any      redirects to the launch page for ANY cookie value (must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ONEORZERO_MODE", "patched")
DIRS = ("/ooz", "", "/aims", "/oneorzero")
FORGED = "eJwrtjI0tlJKTMnNzMssLilKLMkvUrJ29PQNBgBsjwh2"
PAGE = "<html><body><h1>Login</h1><p>Powered by OneOrZero</p></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if not any(path == d + "/index.php" for d in DIRS):
            body = b"Not found"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        cookie = self.headers.get("Cookie", "")
        if (MODE == "any" and "oozimsrememberme=" in cookie) or (MODE == "vuln" and "oozimsrememberme=" + FORGED in cookie):
            self.send_response(302)
            self.send_header("Location", "?controller=launch")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = PAGE.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
