#!/usr/bin/env python3
"""Sun/Oracle OpenSSO web interface detection mock (no CVE).

GET /UI/Login.jsp, /opensso/UI/Login.jsp, /sso/UI/Login.jsp

OSO_MODE
  vuln     the page carries OpenSSO and the X-DSAMEVersion header (served on /opensso only)
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page naming OpenSSO without the X-DSAMEVersion header (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("OSO_MODE", "patched")
PAGE = "<html><head><title>OpenSSO</title></head></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, dsame=False):
        body = body.encode()
        self.send_response(code)
        if dsame:
            self.send_header("X-DSAMEVersion", "Oracle OpenSSO 8.0")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE, True)
        if path == "/opensso/UI/Login.jsp":
            if MODE == "vuln":
                return self._send(200, PAGE, True)
            if MODE == "partial":
                return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
