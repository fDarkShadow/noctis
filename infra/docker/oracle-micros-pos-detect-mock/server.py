#!/usr/bin/env python3
"""Oracle MICROS POS (Simphony Mobile Web Server) detection mock (no CVE).

GET /

MICROS_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  nohdr    the page without the Server header (FP guard)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MICROS_MODE", "patched")
PAGE = "<html><head><title>Simphony Mobile Web Server</title></head><body><h1>MICROS Simphony</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if MODE != "nohdr":
            self.send_header("Server", "mCommerceMobileWebServer")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo" or (MODE == "nohdr" and path == "/"):
            return self._send(200, PAGE)
        if path == "/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
