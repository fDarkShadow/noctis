#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# COOKIE_MODE: vuln (one cookie without Secure, one with), patched (every cookie Secure), nocookie (no Set-Cookie)
MODE = os.environ.get("COOKIE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_GET(self):
        body = b"<html><body>home</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if MODE == "vuln":
            self.send_header("Set-Cookie", "tracker=abc123; Path=/; HttpOnly")
            self.send_header("Set-Cookie", "session=zzz; Path=/; Secure; HttpOnly")
        elif MODE == "patched":
            self.send_header("Set-Cookie", "tracker=abc123; Path=/; HttpOnly; Secure")
            self.send_header("Set-Cookie", "session=zzz; Path=/; secure")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
