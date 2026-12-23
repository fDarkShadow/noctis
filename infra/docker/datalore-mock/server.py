#!/usr/bin/env python3
"""JetBrains Datalore mock, replies taken from the official 2026.1.1 (vuln) and 2026.2.1 (patched) images.

DATALORE_MODE      vuln | patched
DATALORE_CATCHALL  "1": every path returns a passwd file
"""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("DATALORE_MODE", "patched") == "vuln"
CATCHALL = os.environ.get("DATALORE_CATCHALL") == "1"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
FRONT = "<!DOCTYPE html>\n<html><head><title>JetBrains Datalore: A powerful environment for Jupyter notebooks.</title></head></html>\n"
SESSION = [("Set-Cookie", "DATALORESESSIONID=NWI4MTNhY2M; Path=/; HttpOnly; SameSite=Lax")]

class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self._send(200, FRONT, "text/html;charset=UTF-8", SESSION)
        elif CATCHALL:
            self._send(200, PASSWD, "application/octet-stream")
        elif VULN and path.startswith("/blobs/..%2f") and unquote(path).endswith("/etc/passwd"):
            self._send(200, PASSWD, "application/octet-stream")
        else:
            self._send(404, FRONT, "text/html;charset=UTF-8", SESSION)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
