#!/usr/bin/env python3
"""HUMAX gateway web interface detection mock (no CVE).

GET /

HUMAXGW_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  nomodel  page served but POST /api carries no model (must not report)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("HUMAXGW_MODE", "patched")
PAGE = "<html><head><title id=\"model_title\">Quick Setup</title></head><body>HUMAX<fieldset><legend>Login Area</legend></fieldset></body></html>"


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

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        if urlsplit(self.path).path == "/api" and MODE in ("vuln", "echo"):
            return self._send(200, '{"result":{"IMG_CurrentModel" : "HGA12R-02","Device_vendor" : "HUMAX"}}')
        self._send(404, "Not found")

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/":
            if MODE in ("vuln", "nomodel"):
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
