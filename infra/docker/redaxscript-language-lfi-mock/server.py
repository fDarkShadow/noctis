#!/usr/bin/env python3
"""Redaxscript 0.2.0 index.php language parameter local file inclusion mock.

REDAX_MODE: vuln (traversal in language reads files), patched (parameter ignored), echo (every request returns passwd)
REDAX_DIR: directory the CMS is served under (default "")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("REDAX_MODE", "patched")
DIR = os.environ.get("REDAX_DIR", "").rstrip("/")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path not in (DIR + "/index.php", DIR + "/"):
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, PASSWD)
        if MODE == "vuln" and "language=" in u.query:
            tail = u.query.split("language=", 1)[1].replace("%00", "")
            if tail.endswith("etc/passwd"):
                return self._send(200, PASSWD)
            if tail.endswith("windows/win.ini"):
                return self._send(200, WININI)
        self._send(200, "<html><title>Redaxscript</title></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
