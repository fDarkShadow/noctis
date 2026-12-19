#!/usr/bin/env python3
"""ZNC web interface detection mock (no CVE).

GET /

ZNC_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  hdr      Server: ZNC header only (no body marker)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ZNC_MODE", "patched")
PAGE = "<html><head><title>ZNC - Web Frontend</title></head><body>ZNC</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, server=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if server:
            self.send_header("Server", server)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "hdr" and path == "/":
            return self._send(200, "<html>x</html>", "ZNC - http://znc.in")
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
