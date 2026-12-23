#!/usr/bin/env python3
"""WordPress with Yoco Payments: readme and the /yoco/logs route.

YOCO_MODE=vuln (3.8.8) follows a traversal holding 'yoco'; patched (3.10.1) has no route.
YOCO_VERSION overrides the readme version; YOCO_ANSWER=all returns a password file everywhere.
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("YOCO_MODE", "patched") == "vuln"
ALL = os.environ.get("YOCO_ANSWER") == "all"
VERSION = os.environ.get("YOCO_VERSION", "3.8.8" if VULN else "3.10.1")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/yoco-payment-gateway/readme.txt":
            self._send(200, f"=== Yoco Payments ===\nStable tag: {VERSION}\n", "text/plain")
            return
        name = query.get("file", [""])[0]
        if os.environ.get("YOCO_ANSWER") == "noroute":
            self._send(404, '{"code":"rest_no_route"}', "application/json")
        elif ALL:
            self._send(200, PASSWD, "text/plain")
        elif VULN and query.get("rest_route") == ["/yoco/logs"] and "yoco" in name and name.endswith("../etc/passwd"):
            self._send(200, PASSWD, "application/json")
        else:
            self._send(404, '{"message":"Not found"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
