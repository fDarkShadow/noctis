#!/usr/bin/env python3
"""Yealink IP phone web interface detection mock (no CVE).

GET / and /servlet?m=mod_listener&p=login&q=loginForm

YEALINKD_MODE
  vuln     200 with "Server: yealink"
  alt      200 without that header, page titled Yealink
  patched  nothing served (404)
  partial  200 generic page, "Yealink" only in the text (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("YEALINKD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    # the default Server header is the only one sent: "yealink" in vuln mode, a generic one otherwise
    server_version = "yealink" if MODE == "vuln" else "httpd"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, server=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/servlet?m=mod_listener&p=login&q=loginForm"):
            if MODE == "vuln":
                return self._send(200, "<html><body>login</body></html>", "yealink")
            if MODE == "alt":
                return self._send(200, "<html><head><title>Yealink T46S</title></head></html>")
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head><body>Yealink dealer</body></html>")
        self._send(404, "Not found")



if __name__ == "__main__":
    serve(Handler, HTTPServer)
