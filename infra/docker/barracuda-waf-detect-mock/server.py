#!/usr/bin/env python3
"""Barracuda Web Application Firewall Detection mock (no CVE).

GET /cgi-mod/index.cgi

BARRACUDA_WAF_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  vuln_alt the page uses the second layout (<span>Barracuda</span> + a=bws_product)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("BARRACUDA_WAF_MODE", "patched")
PAGE = "<html><head><title>Barracuda Web Application Firewall - Login</title></head><body><span>Barracuda</span></body></html>"

PAGE_ALT = '<html><head><title>Login</title></head><body><span>Barracuda</span><a href="/cgi-mod/index.cgi?a=bws_product">x</a></body></html>'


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
        if path == "/cgi-mod/index.cgi":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "vuln_alt":
                return self._send(200, PAGE_ALT)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
