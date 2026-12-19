#!/usr/bin/env python3
"""Apache Axis2 web services listing detection mock (no CVE).

GET /services/

AXSV_MODE
  vuln     the product page is served on /services/
  patched  the page is not served (404)
  echo     every path returns the page (the control request must suppress it)
  partial  200 generic page without the product markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("AXSV_MODE", "patched")
PAGE = "<html><head><title>Axis2: Services</title></head><body><h1>Available services</h1></body></html>"
HEADERS = {}
CODE = 200


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return HEADERS["Server"] if MODE in ("vuln", "echo") and "Server" in HEADERS else "mock"

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            if k.lower() != "server":
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo" or (MODE == "vuln" and path in ["/services/", "/axis2/services/", "/services/listServices", "/axis2/services/listServices"]):
            return self._send(CODE, PAGE, HEADERS)
        if MODE == "partial" and path in ["/services/", "/axis2/services/", "/services/listServices", "/axis2/services/listServices"]:
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
