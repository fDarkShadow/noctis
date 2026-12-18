#!/usr/bin/env python3
"""F5 BIG-IP cookie persistence mock.

BIGIPCOOKIE_MODE:
  vuln     GET / sets BIGipServerpool_http=1677787402.20480.0000 (10.1.1.100:80, clear-text form)
  patched  GET / sets the encrypted form BIGipServerpool_http=!<base64>
  body     honeypot: the clear-text cookie text is only in the page body, not in a header
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BIGIPCOOKIE_MODE", "patched")
CLEAR = "BIGipServerpool_http=1677787402.20480.0000; path=/"
ENCRYPTED = "BIGipServerpool_http=!Zx9QmZ1w8a0KJ2c3b1sUo4vYk7q5d6n8hT2yRrWlP0e9aXcVbN3mQ==; path=/; Httponly"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html><body>welcome</body></html>"
        if MODE == "body":
            body = ("<html><body>Set-Cookie: " + CLEAR + "</body></html>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if MODE == "vuln":
            self.send_header("Set-Cookie", "JSESSIONID=abc123; path=/")
            self.send_header("Set-Cookie", CLEAR)
        elif MODE == "patched":
            self.send_header("Set-Cookie", ENCRYPTED)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
