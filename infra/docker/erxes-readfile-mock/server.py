#!/usr/bin/env python3
"""erxes core /read-file mock (CVE-2024-57186).

ERXES_MODE: vuln (local storage, key joined to the upload folder), patched (key sanitized),
s3 (vulnerable release with cloud storage: the key is an object name), proxied (vuln, served
under /gateway only), catchall (not erxes: every address returns a passwd file).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ERXES_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, PASSWD, "text/plain")
        route = "/gateway/read-file" if MODE == "proxied" else "/read-file"
        if url.path != route:
            return self._send(404, "Cannot GET")
        key = parse_qs(url.query).get("key", [""])[0]
        if not key:
            return self._send(200, "Invalid key")
        if MODE in ("vuln", "proxied") and key.startswith("../") and key.endswith("/etc/passwd"):
            return self._send(200, PASSWD, "application/octet-stream")
        if MODE == "s3":
            return self._send(404, "Not found")
        self._send(500, "Error: ENOENT: no such file or directory")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
