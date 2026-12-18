#!/usr/bin/env python3
"""Barracuda Web Application Firewall web interface detection mock (no CVE).

GET /cgi-mod/index.cgi

BWAF_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  span     title-less page with the Barracuda span + bws_product link
  echospan every path returns the span page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("BWAF_MODE", "patched")
PAGE = "<html><head><title>Barracuda Web Application Firewall - Login</title><link rel=\"stylesheet\" href=\"/barracuda.css?v=12.1.0.012\"></head><body></body></html>"


SPAN = "<html><body><span>Barracuda</span><a href=\"?a=bws_product\">Product</a></body></html>"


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
        if MODE == "echospan":
            return self._send(200, SPAN)
        if MODE == "span" and path == "/cgi-mod/index.cgi":
            return self._send(200, SPAN)
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/cgi-mod/index.cgi":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
