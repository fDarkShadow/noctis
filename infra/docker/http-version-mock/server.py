#!/usr/bin/env python3
"""Web service answering with a configurable HTTP version (HTTP:80 + HTTPS:443).

HTTPVER_MODE:
  vuln     - replies "HTTP/1.1 200 OK"
  http10   - replies "HTTP/1.0 200 OK"
  patched  - replies "HTTP/1.1 502 Bad Gateway" (broken front end, not reported)
"""
import os
import socketserver
from http.server import HTTPServer
from mocklib import serve

MODE = os.environ.get("HTTPVER_MODE", "patched")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        data = b""
        try:
            while b"\r\n\r\n" not in data and len(data) < 4096:
                chunk = self.request.recv(1024)
                if not chunk:
                    break
                data += chunk
        except OSError:
            pass
        if not data:
            return
        if MODE == "http10":
            status = "HTTP/1.0 200 OK"
        elif MODE == "vuln":
            status = "HTTP/1.1 200 OK"
        else:
            status = "HTTP/1.1 502 Bad Gateway"
        body = b"noctis"
        head = "%s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (status, len(body))
        try:
            self.request.sendall(head.encode() + body)
        except OSError:
            pass


if __name__ == "__main__":
    serve(Handler, HTTPServer)
