#!/usr/bin/env python3
import os
import re
from hashlib import md5
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit, unquote_plus
from mocklib import serve

MODE = os.environ.get("ONEAPI_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/status":
            return self._send(404, "Not Found")
        name = "New API" if MODE == "other" else "One API"
        self._send(200, '{"data":{"system_name":"%s","version":"v0.6.11-preview.7"},"success":true}' % name, "application/json")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path != "/api/user/login":
            return self._send(404, "Not Found")
        if MODE != "patched" and body == b'{"username":"root","password":"123456"}':
            return self._send(200, '{"data":{"username":"root","role":100},"message":"","success":true}', "application/json")
        self._send(200, '{"message":"invalid username or password","success":false}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
