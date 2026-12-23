#!/usr/bin/env python3
# RED-V Super Digital Signage System web port (CVE-2020-36921).
# REDV_MODE: vuln | patched (logs refused) | catchall (any .log is served) | html (SPA page)
import os
import re
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("REDV_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        log = "2026-12-23 10:11:%02d I/%s: started\n"
        names = {"/downloader.log": 1, "/launcher.log": 2, "/player.log": 3}
        if MODE == "catchall" and self.path.endswith(".log"):
            return self._send(200, log % (len(self.path) % 60, self.path), "text/plain")
        if MODE == "html":
            return self._send(200, "<html><body>10:11:12</body></html>")
        if MODE == "vuln" and self.path in names:
            n = names[self.path]
            return self._send(200, log % (n, self.path[1:-4]), "text/plain")
        self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
