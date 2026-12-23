#!/usr/bin/env python3
"""Omega 5000 api/session/fa_auth.php. The vulnerable mode calls the URL of an injected command."""
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("OMEGA76638_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, '{"message":"Not found"}')

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/api/session/fa_auth.php":
            return self._send(404, '{"message":"Not found"}')
        if not VULN:
            return self._send(401, '{"message":"Unauthorized"}')
        try:
            code = str(json.loads(data).get("two_factor_code", ""))
        except ValueError:
            code = ""
        found = re.search(r";\s*curl [^;|]*?(http://\S+)", code)
        if found:
            try:
                urllib.request.urlopen(found[1], timeout=5).read()
            except OSError:
                pass
        self._send(200, '{"message":"Verification failed"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
