#!/usr/bin/env python3
"""Symantec Web Security banner mock (CVE-2007-0563 / CVE-2007-0564).

Only the `Server: SWS-<version>` header matters. Vuln mode advertises
SWS-3.0.1.80 (< 3.0.1.85), patched mode SWS-3.0.1.85 (first fixed release).
SWS_SERVER overrides the whole Server value to exercise the numeric compare,
the `SWS-` gate and the 2.x branch. Every page body and an extra header carry a
decoy `SWS-3.0.1.80` so TN hosts prove the match is scoped to the Server line.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SWS_MODE", "patched") == "vuln"
SERVER = os.environ.get("SWS_SERVER") or ("SWS-3.0.1.80" if VULN_MODE else "SWS-3.0.1.85")

PAGE = "<html><head><title>Symantec Web Security</title></head><body>Decoy: Server: SWS-3.0.1.80</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return SERVER

    def sys_version_string(self):
        return ""

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Decoy", "Server: SWS-3.0.1.80")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200 if self.path in ("/", "/index.html") else 404, PAGE)

    def do_HEAD(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
