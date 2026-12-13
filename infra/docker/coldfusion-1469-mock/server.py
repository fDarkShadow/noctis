#!/usr/bin/env python3
# Mock for CVE-2003-1469 — ColdFusion MX /CFIDE/probe.cfm path disclosure.
#
# COLDFUSION_MODE
#   vuln    : /CFIDE/probe.cfm returns the ColdFusion error page naming the file.
#   patched : the page is gone (404).
#   static  : every path returns a page quoting "Error occurred in" with no
#             Windows path ending in probe.cfm.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("COLDFUSION_MODE", "patched")

ERROR = (
    "<html><head><title>Error Occurred While Processing Request</title></head><body>"
    "<h1>Error Occurred While Processing Request</h1>"
    "<p>The error occurred in C:\\CFusionMX\\wwwroot\\CFIDE\\probe.cfm: line 7</p>"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "static":
            self._send(200, "<html><body>Docs: Error occurred in the template, see the manual.</body></html>")
        elif MODE == "vuln" and path == "/CFIDE/probe.cfm":
            self._send(500, ERROR)
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
