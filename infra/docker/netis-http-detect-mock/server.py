#!/usr/bin/env python3
"""Netis router web interface detection mock (no CVE).

GET /login.htm, /index.htm

NETIS_MODE
  vuln     every path answers 401 with Basic realm "WF2409E" (whole web root behind Basic auth)
  ctx      /index.htm answers 200 with the netcore.js page (second marker branch)
  patched  404
  echo     every path answers 200 with the netcore.js page (control must suppress it)
  partial  generic 401 realm and generic 200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("NETIS_MODE", "patched")
PAGE = '<html><head><script src="script/netcore.js"></script></head><body>netis-systems.com<</body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        realm = {"WWW-Authenticate": 'Basic realm="WF2409E"'}
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln":
            return self._send(401, "Unauthorized", realm)
        if MODE == "ctx" and path == "/index.htm":
            return self._send(200, PAGE)
        if MODE == "partial" and path in ("/login.htm", "/index.htm"):
            if path == "/login.htm":
                return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="Router"'})
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
