#!/usr/bin/env python3
"""Web server that hides its Server header on a plain GET (HTTP:80 + HTTPS:443).

HIDDEN_MODE:
  vuln     - GET / carries no Server header, but HEAD requests do (Server: noctis-hidden/1.0)
  patched  - every reply carries a Server header, including GET /
  plain    - no reply ever carries a Server header
"""
import os
import socketserver
from http.server import HTTPServer
from mocklib import serve

MODE = os.environ.get("HIDDEN_MODE", "patched")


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
        text = data.decode("latin1")
        is_head = text.startswith("HEAD ")
        is_get = text.startswith("GET ")
        server = None
        if MODE == "patched":
            server = "noctis-hidden/1.0"
        elif MODE == "vuln" and is_head:
            server = "noctis-hidden/1.0"
        status = "200 OK" if (is_get or is_head) else "400 Bad Request"
        head = "HTTP/1.0 %s\r\nContent-Type: text/html\r\n" % status
        if server:
            head += "Server: %s\r\n" % server
        head += "Content-Length: 0\r\nConnection: close\r\n\r\n"
        try:
            self.request.sendall(head.encode())
        except OSError:
            pass


if __name__ == "__main__":
    serve(Handler, HTTPServer)
