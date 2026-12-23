#!/usr/bin/env python3
import os
import re
from hashlib import md5
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("SIGNAGE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/system" and MODE in ("vuln", "newer"):
            self._send(200, '{"__v":0,"_id":"1","version":"%s","contentsServer":{"url":"http://192.0.2.1:8080"},'
                       '"networkInterfaces":{"eth0":[{"address":"192.0.2.10","mac":"00:00:5e:00:53:01"}]},'
                       '"serverTime":"2020-12-01T00:00:00.000Z","os":"linux","hostIp":"192.0.2.10"}'
                       % ("2.0.10" if MODE == "newer" else "1.7.8"), "application/json")
        elif self.path == "/api/system":
            self._send(401, '{"message":"Unauthorized"}', "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
