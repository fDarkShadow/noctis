#!/usr/bin/env python3
"""Mock for ColdFusion debug mode (?Mode=debug on a start page).

CFDEBUG_MODE
  vuln    : /index.cfm?Mode=debug appends the debug block.
  patched : debug output is disabled.
  blanket : the debug block on every request (also without Mode=debug).
"""
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CFDEBUG_MODE", "patched")
PAGE = "<html><head><title>Home</title></head><body>Welcome</body></html>"
DEBUG = "<table><tr><td>CF_TEMPLATE_PATH</td><td>/var/www/index.cfm</td></tr></table>"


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
        path, _, query = self.path.partition("?")
        if path not in ("/", "/index.cfm"):
            self._send(404, "not found")
        elif MODE == "blanket":
            self._send(200, PAGE + DEBUG)
        elif MODE == "vuln" and parse_qs(query).get("Mode") == ["debug"]:
            self._send(200, PAGE + DEBUG)
        else:
            self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
