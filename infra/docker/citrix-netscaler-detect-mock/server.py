#!/usr/bin/env python3
"""Citrix NetScaler Gateway logon page mock (no CVE).

GET /vpn/index.html

CNS_MODE
  vuln     the logon page carries the NetScaler Gateway title
  patched  the web interface is not served (404)
  echo     every path returns the logon page (control must suppress it)
  login    Citrix Login title with the do_login form (vuln variant)
  gwtitle  Citrix Gateway title with ns_body (vuln variant)
  css      _ctxstxt_Netscaler CSS class (vuln variant)
  partial  Citrix Login title without the login form action (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CNS_MODE", "patched")
PAGE = "<html><head><title>NetScaler Gateway</title></head><body><form>Log On</form></body></html>"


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
        if path == "/vpn/index.html":
            if MODE == "vuln":
                return self._send(200, PAGE)
            variants = {
                "login": '<html><head><title>Citrix Login</title></head><body><form action="/login/do_login"></form></body></html>',
                "gwtitle": '<html><head><title>Citrix Gateway</title></head><body class="ns_body">Log On</body></html>',
                "css": '<html><body><span class="_ctxstxt_NetscalerLogon">Log On</span></body></html>',
            }
            if MODE in variants:
                return self._send(200, variants[MODE])
            if MODE == "partial":
                return self._send(200, "<html><head><title>Citrix Login</title></head><body>hello</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
