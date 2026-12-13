#!/usr/bin/env python3
"""Oracle HTTP Server Expect header reflection mock.

OHS_EXPECT_MODE:
  vuln     GET /index.html with an Expect header: 200, the Expect header line is copied into the reply headers
  patched  the Expect header is never reflected
  echo     honeypot: every request header is copied into the reply headers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OHS_EXPECT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/index.html":
            body = b"Not found"
            self.send_response(404)
        else:
            body = b"<html><body>It works</body></html>"
            self.send_response(200)
            if MODE == "vuln" and self.headers.get("Expect"):
                self.send_header("Expect", self.headers["Expect"])
            if MODE == "echo":
                for k, v in self.headers.items():
                    self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
