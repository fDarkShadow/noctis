#!/usr/bin/env python3
"""HTTPS cookie Secure attribute mock.

COOKIE_MODE:
  vuln     / sets two cookies, neither with the Secure attribute
  patched  / sets two cookies, both with the Secure attribute
  nocookie / sets no cookie
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("COOKIE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html><body>hello</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if MODE == "vuln":
            self.send_header("Set-Cookie", "lang=en; Path=/")
            self.send_header("Set-Cookie", "sid=abcdef123456; Path=/; HttpOnly")
        elif MODE == "patched":
            self.send_header("Set-Cookie", "lang=en; Path=/; Secure")
            self.send_header("Set-Cookie", "sid=abcdef123456; Path=/; Secure; HttpOnly")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
