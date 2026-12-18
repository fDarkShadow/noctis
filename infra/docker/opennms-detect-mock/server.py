#!/usr/bin/env python3
"""OpenNMS web console detection mock (no CVE).

GET /login.jsp

OPENNMS_DETECT_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  ctx      page only under /opennms/login.jsp
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("OPENNMS_DETECT_MODE", "patched")
PAGE = "<html><head><title>OpenNMS Web Console</title></head><body><h1>OpenNMS</h1><a>Login</a><footer>OpenNMS Group, Inc.</footer></body></html>"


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "ctx" and path == "/opennms/login.jsp":
            return self._send(200, PAGE)
        if path == "/login.jsp":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
