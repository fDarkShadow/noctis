#!/usr/bin/env python3
"""Siemens SIMATIC S7 web server detection mock (no CVE).

GET /Portal/Portal.mwsl?PriNav=Ident

S7HTTP_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("S7HTTP_MODE", "patched")
PAGE = "<html><head><title>SIMATIC&nbsp;S7-1200</title><link rel=\"stylesheet\" href=\"S7Web.css\"></head><body><img src=\"siemens.png\" alt=\"Siemens\"><table class=\"s7webtable\"><tr><td alt=\"Simatic Controller\"></td></tr></table></body></html>"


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
        path = self.path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/Portal/Portal.mwsl?PriNav=Ident":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
