#!/usr/bin/env python3
"""Microsoft IIS mock — ASP source disclosure via trailing %5C (CVE-2000-0246).

IIS_0246_MODE:
  vuln     /index.asp%5C (also default.asp, login.asp) returns the script source
           as 200 application/octet-stream; the plain URL runs the page (text/html)
  patched  the %5C URL is rejected (404)
  blanket  every request answers 200 application/octet-stream (must not be reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("IIS_0246_MODE", "patched")
PAGES = ("/index.asp", "/default.asp", "/login.asp")
SOURCE = '<% Response.Write "hello" %>\r\n<html><body>shop</body></html>\r\n'


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Microsoft-IIS/4.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if MODE == "blanket":
            return self._send(200, SOURCE, "application/octet-stream")
        if MODE == "vuln" and p.lower().endswith("%5c") and p[:-3].lower() in PAGES:
            return self._send(200, SOURCE, "application/octet-stream")
        if p.lower() in PAGES:
            return self._send(200, "<html><body>shop</body></html>")
        return self._send(404, "<h2>HTTP 404 - File not found</h2>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
