#!/usr/bin/env python3
"""HTTP compression mock for the BREACH precondition check (CVE-2013-3587).

BREACH_MODE:
  vuln     compresses the response with gzip when the client sends Accept-Encoding: gzip
  patched  never compresses
"""
import gzip
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("BREACH_MODE", "patched") == "vuln"
BODY = (b"<html><body><form><input type=hidden name=csrf value=abc123></form>"
        + b"<p>hello hello hello hello hello hello</p></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body, enc = BODY, None
        if VULN and "gzip" in self.headers.get("Accept-Encoding", ""):
            body, enc = gzip.compress(BODY), "gzip"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if enc:
            self.send_header("Content-Encoding", enc)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
