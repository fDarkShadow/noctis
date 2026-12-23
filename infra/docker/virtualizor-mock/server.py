#!/usr/bin/env python3
"""Softaculous Virtualizor admin login mock (CVE-2026-43641).

VIRTUALIZOR_MODE: vuln (3.2.9 patch 8), patched (3.2.9 patch 9), v300 (3.0.0,
unaffected), v330 (3.3.0 without patch level), nopatch
(3.2.8 without patch level), other (another Softaculous
product using the same stylesheet loader), otherold (the same with release 3.2.8).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VIRTUALIZOR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    VERSIONS = {"vuln": "3.2.9.8", "patched": "3.2.9.9", "v300": "3.0.0.4", "v330": "3.3.0.", "nopatch": "3.2.8.", "other": "3.2.9.1", "otherold": "3.2.8."}

    def do_GET(self):
        if self.path != "/index.php?act=login":
            return self._send(404, "Not found")
        name = "Webuzo" if MODE in ("other", "otherold") else "Virtualizor"
        self._send(200, "<html><head><title>Login</title><link rel=\"stylesheet\" type=\"text/css\" "
                   "href=\"/themes/default/css/givecss.php?givecss%%5B0%%5D=bootstrap.min.css&givecss%%5B1%%5D=style.css&%s\" />"
                   "</head><body><svg><title>%s</title></svg><form name=\"loginform\" method=\"post\"></form></body></html>"
                   % (self.VERSIONS[MODE], name))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
