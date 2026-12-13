#!/usr/bin/env python3
"""PHPads 2.0 ads.dat mock (no CVE).

PHPADS_MODE
  vuln      /phpads/admin.php is the PHPads admin page and /phpads/ads.dat returns the credential records
  patched   ads.dat is denied (403)
  catchall  every other path returns the credential records (the unknown-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PHPADS_MODE", "patched")
ADMIN = "<html><head><title>PHPads Admin</title></head><body><a href=\"/\">PHPads</a></body></html>"
DAT = "user=admin7\npass=secret42\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.partition("?")[0]
        if path == "/phpads/admin.php":
            self._send(200, ADMIN)
        elif path == "/phpads/ads.dat":
            self._send(200, DAT) if MODE in ("vuln", "catchall") else self._send(403, "Forbidden")
        elif MODE == "catchall":
            self._send(200, DAT)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
