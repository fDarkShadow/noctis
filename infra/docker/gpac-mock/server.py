#!/usr/bin/env python3
"""GPAC httpout mock (CVE-2026-138294).

GPAC_MODE: vuln (26.02, passwd through encoded traversal), windows (win.ini instead), noroot (26.02, no readable
directory), patched (26.07), catchall (every path returns passwd), other (not GPAC, returns passwd on traversal).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GPAC_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
WININI = "; for 16-bit app support\n[fonts]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        if MODE == "other":
            return "nginx"
        return "GPAC 26.07" if MODE in ("patched", "catchall") else "GPAC 26.02"

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.lower()
        traversal = path.startswith("/%2e%2e%2f")
        if MODE == "catchall":
            self._send(200, PASSWD + WININI)
        elif traversal and MODE in ("vuln", "other") and path.endswith("etc/passwd"):
            self._send(200, PASSWD)
        elif traversal and MODE == "windows" and path.endswith("windows/win.ini"):
            self._send(200, WININI)
        else:
            self._send(404, "Resource %s cannot be resolved" % self.path)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
