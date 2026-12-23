#!/usr/bin/env python3
"""Postiz media route (CVE-2026-19264). MOCK_VARIANT: other = not Postiz; catchall = answers any traversal with a passwd file."""
import os
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("POSTIZ_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/auth/login":
            title = "Acme Login" if VARIANT == "other" else "Gitroom Login"
            self._send(200, "<html><head><title>%s</title></head><body>Postiz</body></html>" % title)
            return
        if path.startswith("/uploads/") and "%2f" in path.lower():
            target = unquote(path)
            if VARIANT in ("catchall", "other") or (VULN and target.endswith("/etc/passwd")):
                self._send(200, PASSWD, "application/octet-stream")
            else:
                self._send(404 if not VULN else 500, "Not found", "text/plain")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
