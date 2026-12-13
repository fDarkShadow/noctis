#!/usr/bin/env python3
"""WPAD /wpad.dat mock.

WPAD_MODE:
  vuln     /wpad.dat serves a proxy auto-config script with its MIME type
  patched  /wpad.dat is 404
  html     /wpad.dat answers 200 text/html with FindProxyForURL text (wrong type, must not match)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WPAD_MODE", "patched")
PAC = "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wpad.dat" and MODE == "vuln":
            self._send(200, PAC, "application/x-ns-proxy-autoconfig")
        elif self.path == "/wpad.dat" and MODE == "html":
            self._send(200, "<html>FindProxyForURL docs</html>", "text/html")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
