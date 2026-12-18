#!/usr/bin/env python3
"""IIS 5 .printer ISAPI filter mock.

IIS5PRN_MODE:
  vuln     /NULL.printer answers 200 "Error in web printer install"; other paths 404
  patched  /NULL.printer is 404
  echo     honeypot: every path answers the printer error text (the random control suppresses it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("IIS5PRN_MODE", "patched")
MARK = "Error in web printer install"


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
        path = self.path.split("?")[0]
        if MODE == "echo" or (MODE == "vuln" and path == "/NULL.printer"):
            return self._send(200, "<html><body>%s</body></html>" % MARK)
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
