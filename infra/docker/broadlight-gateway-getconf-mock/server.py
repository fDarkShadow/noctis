#!/usr/bin/env python3
"""Broadlight Residential Gateway getconf.cgi mock.

BROADLIGHT_MODE:
  vuln     / shows the gateway title, /cgi-bin/getconf.cgi returns an XML config with username and password
  patched  getconf.cgi requires authentication (401)
  echo     honeypot: every path returns the gateway title and the XML config
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BROADLIGHT_MODE", "patched")
HOME = "<html><head><title>Broadlight Residential Gateway</title></head><body>Login</body></html>"
CONF = "<config><username>admin</username><password>s3cret</password></config>"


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

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "echo":
            return self._send(200, HOME + CONF)
        if path == "/":
            return self._send(200, HOME)
        if path == "/cgi-bin/getconf.cgi":
            if MODE == "vuln":
                return self._send(200, CONF, "text/xml")
            return self._send(401, "Unauthorized")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
