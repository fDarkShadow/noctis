#!/usr/bin/env python3
"""IBM WebSphere / Liberty HTTP detection mock (no CVE).

WSHD_MODE
  vuln     "/" is the WebSphere welcome page with a WASRemoteRuntimeVersion attribute
  liberty  "/" has a "WebSphere Liberty 23.0.0.3" title
  server   only the Server header says "WebSphere Application Server/8.5"
  patched  nothing WebSphere-like (404)
  echo     every path returns the welcome page (control must suppress it)
  partial  200 generic page (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WSHD_MODE", "patched")
PAGE = '<html><head><title>WebSphere Application Server V9.0.5.12</title></head><body WASRemoteRuntimeVersion="9.0.5.12">Welcome</body></html>'
LIB = "<html><head><title>WebSphere Liberty 23.0.0.3</title></head><body>Liberty</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, server=None):
        body = body.encode()
        self.send_response(code)
        if server:
            self.send_header("Server", server)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/":
            return self._send(200, PAGE)
        if MODE == "liberty" and path == "/":
            return self._send(200, LIB)
        if MODE == "server" and path == "/":
            return self._send(200, "<html>Welcome</html>", server="WebSphere Application Server/8.5")
        if MODE == "partial":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
