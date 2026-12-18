#!/usr/bin/env python3
"""Rockwell Automation MicroLogix PLC web interface detected mock (no CVE).

GET /home.htm

MICROLOGIX_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
  nosrv    page served without the A-B WWW Server header (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MICROLOGIX_MODE", "patched")
PAGE = "<html><head><title>Rockwell Automation</title></head><body><h1>MicroLogix 1100 Processor</h1><table><tr><td>Device Name</td><td>MLX1100</td></tr><tr><td>OS Series/Revision</td><td>Series B FRN 14.000</td></tr></table></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, server="A-B WWW/0.1"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", server)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/home.htm":
            if MODE == "nosrv":
                return self._send(200, PAGE, server="Apache")
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
