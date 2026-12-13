#!/usr/bin/env python3
"""Flussonic Media Server path traversal mock (routes on the raw request line).

FLUSSONIC_MODE:
  vuln     GET /../../../etc/passwd returns /etc/passwd, other paths nothing
  patched  paths with ../ are refused (400)
  echo     honeypot: every path returns the same passwd text
Every response carries `Server: Cowboy`.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FLUSSONIC_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "Cowboy"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return "Cowboy"

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline.split(" ")[1]
        if MODE == "echo":
            return self._send(200, PASSWD)
        if raw == "/":
            return self._send(200, "Flussonic Media Server")
        if "../" in raw:
            if MODE == "patched":
                return self._send(400, "Bad request")
            if MODE == "vuln" and raw == "/../../../etc/passwd":
                return self._send(200, PASSWD)
            return self._send(404, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
