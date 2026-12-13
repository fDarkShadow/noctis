#!/usr/bin/env python3
"""Mock for the Apache mod_info status handler at /server-info.

APSERVERINFO_MODE
  vuln    : /server-info serves the status page.
  patched : the handler is restricted (403).
  blanket : the page for every request.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("APSERVERINFO_MODE", "patched")
PAGE = '<html><head><title>Server Information</title></head><body><h1>Apache Server Information</h1><dl><dt><strong>Server Version:</strong> <font size="+1"><tt>Apache/2.4.58 (Unix)</tt></font></dt></dl></body></html>'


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
        if MODE == "blanket" or (MODE == "vuln" and self.path == "/server-info"):
            self._send(200, PAGE)
        elif MODE == "patched" and self.path == "/server-info":
            self._send(403, "forbidden")
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
