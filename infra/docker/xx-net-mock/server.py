#!/usr/bin/env python3
"""XX-Net web console mock (CVE-2026-149799).

XXNET_MODE: vuln | patched | catchall (every path answers a passwd file) | other (not XX-Net).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("XXNET_MODE", "patched")
TITLE = "Other console" if MODE == "other" else "XX-Net"
PASSWD = "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path
        if path == "/":
            return self._send(200, "<html><head><title>%s</title></head><body></body></html>" % TITLE)
        if MODE == "catchall":
            return self._send(200, PASSWD)
        if ".." not in path and path == "/module/launcher//etc/passwd" and MODE in ("vuln", "other"):
            return self._send(200, PASSWD)
        self._send(404, "File not found.")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
