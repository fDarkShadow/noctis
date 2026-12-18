#!/usr/bin/env python3
"""SolarWinds Orion NPM web console detection mock (no CVE).

SWNPM_MODE
  vuln     /Orion/Login.aspx names the platform and the NPM module (with a version)
  legacy   /Orion/Login.aspx is 404, /Login.asp carries the page
  patched  both paths 404
  platform 200 page naming SolarWinds Orion but another module (must not be reported)
  echo     every path returns the page (still reported: markers are product specific)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SWNPM_MODE", "patched")
PAGE = "<html><head><title>SolarWinds Orion</title></head><body>SolarWinds Platform - Network Performance Monitor 12.5.1 Login</body></html>"
OTHER = "<html><head><title>SolarWinds Orion</title></head><body>SolarWinds Platform - Server and Application Monitor 2020.2 Login</body></html>"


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
        path = self.path.split("?")[0]
        if MODE == "vuln" and path == "/Orion/Login.aspx":
            return self._send(200, PAGE)
        if MODE == "legacy" and path == "/Login.asp":
            return self._send(200, PAGE)
        if MODE == "platform" and path == "/Orion/Login.aspx":
            return self._send(200, OTHER)
        if MODE == "echo":
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
