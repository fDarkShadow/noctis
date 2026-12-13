#!/usr/bin/env python3
"""JustAddCommerce rtm.log exposure mock (no CVE).

JRL_MODE
  vuln      /rtm.log returns the checkout log (placeholder values)
  patched   the log answers 403
  catchall  every path returns the log (the absent-name control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("JRL_MODE", "patched")
LOG = "HttpPost Retry 1\r\ncheckouthtml=thanks.html&password=PLACEHOLDER\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, LOG)
        if self.path == "/rtm.log":
            return self._send(200, LOG) if MODE == "vuln" else self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
