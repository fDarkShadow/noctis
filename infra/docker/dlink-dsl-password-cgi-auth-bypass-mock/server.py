#!/usr/bin/env python3
"""D-Link DSL router password.cgi authentication bypass mock.

DLDSL_MODE:
  vuln     /password.cgi serves the Access Control -- Passwords page without login
  patched  /password.cgi redirects to the login page
  echo     honeypot: every path returns the password page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DLDSL_MODE", "patched")
PAGE = ("<html><head><title>D-Link</title></head><body><h1>Access Control -- Passwords</h1>"
        "<p>Access to your DSL router is controlled through three user accounts</p>"
        "<script>\npwdAdmin = 'noctis-not-a-secret';\npwdSupport = 'x';\npwdUser = 'x';\n</script>"
        "</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "echo":
            return self._send(200, PAGE)
        if p == "/password.cgi":
            if MODE == "vuln":
                return self._send(200, PAGE)
            return self._send(302, "", {"Location": "/login.html"})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
