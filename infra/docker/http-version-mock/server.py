#!/usr/bin/env python3
"""HTTP protocol version mock (no CVE).

HV_MODE:
  vuln     answers "GET / HTTP/1.1" with an "HTTP/1.1 200 OK" status line
  http10   answers with an "HTTP/1.0 200 OK" status line
  patched  answers with "HTTP/1.1 502 Bad Gateway" (a broken server: not reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HV_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html><body>ok</body></html>"
        ver = "HTTP/1.0" if MODE == "http10" else "HTTP/1.1"
        code = "502 Bad Gateway" if MODE == "patched" else "200 OK"
        self.wfile.write(("%s %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
                          % (ver, code, len(body))).encode() + body)
        self.close_connection = True


if __name__ == "__main__":
    serve(Handler, HTTPServer)
