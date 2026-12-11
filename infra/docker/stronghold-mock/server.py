#!/usr/bin/env python3
"""Red Hat Stronghold mock — /stronghold-info and /stronghold-status disclosure (CVE-2001-0868).

Environment:
  STRONGHOLD_MODE  vuln | patched (default)
                     vuln:    both pages answer 200 with the Stronghold titles
                     patched: pages restricted (403)
  STRONGHOLD_ONLY  info | status — in vuln mode serve only that page
  STRONGHOLD_ECHO  1 = catch-all 200 page that echoes the requested path (must not be reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

VULN = os.environ.get("STRONGHOLD_MODE", "patched") == "vuln"
ONLY = os.environ.get("STRONGHOLD_ONLY", "")
ECHO = os.environ.get("STRONGHOLD_ECHO", "") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if ECHO:
            self._send(200, "<html><body>You requested %s</body></html>" % path)
        elif VULN and path == "/stronghold-info" and ONLY in ("", "info"):
            self._send(200, "<html><head><title>Stronghold Server Information</title></head><body>ServerRoot /usr/local/stronghold</body></html>")
        elif VULN and path == "/stronghold-status" and ONLY in ("", "status"):
            self._send(200, "<html><head><title>Stronghold Server Status for localhost</title></head><body>Server uptime</body></html>")
        elif path in ("/stronghold-info", "/stronghold-status"):
            self._send(403, "<html><body><h1>Forbidden</h1></body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
