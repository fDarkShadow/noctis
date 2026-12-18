#!/usr/bin/env python3
"""IBM Endpoint Manager MDM detection mock (no CVE).

IEM_MODE
  vuln     / : Mobile Device Enrollment page, _mdm_session cookie, Server: Jetty
  patched  404 everywhere
  echo     every path returns the page (control must suppress it)
  partial  / : page without the cookie (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("IEM_MODE", "patched")
PAGE = "<html><body><h1>Welcome</h1><h2>Mobile Device Enrollment</h2></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookie=True):
        body = body.encode()
        self.send_response_only(code)
        self.send_header("Server", "Jetty(7.6.0.v20120127)")
        self.send_header("Set-Cookie", "other=1; Path=/")
        if cookie:
            self.send_header("Set-Cookie", "_mdm_session=abc123; path=/; HttpOnly")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, PAGE, cookie=False)
        self._send(404, "Not found", cookie=False)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
