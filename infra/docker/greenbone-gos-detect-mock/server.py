#!/usr/bin/env python3
"""Greenbone OS / GSM web login detection mock (no CVE).

GGD_MODE:
  vuln     /login/login.html serves the page; GGD_VARIANT picks the title form
  patched  404
  echo     every path serves the page (the absent-path control must suppress it)
  partial  200 with "Greenbone Security Assistant" title but without "Greenbone OS"
GGD_VARIANT: assistant (default) | manager_span | manager_title | enterprise
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("GGD_MODE", "patched")
VARIANT = os.environ.get("GGD_VARIANT", "assistant")
PAGES = {
    "assistant": "<html><head><title>Greenbone Security Assistant</title></head><body><div class=\"version\">Greenbone OS 22.04</div></body></html>",
    "manager_span": "<html><body><span class=\"title\">Greenbone Security Manager</span></body></html>",
    "manager_title": "<html><head><title>Greenbone Security Manager</title></head><body></body></html>",
    "enterprise": "<html><head><title>Greenbone Enterprise Appliance</title></head><body></body></html>",
}
PARTIAL = "<html><head><title>Greenbone Security Assistant</title></head><body>Welcome</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, PAGES[VARIANT]
        elif path == "/login/login.html" and MODE == "vuln":
            code, body = 200, PAGES[VARIANT]
        elif path == "/login/login.html" and MODE == "partial":
            code, body = 200, PARTIAL
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
