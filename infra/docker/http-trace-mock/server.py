#!/usr/bin/env python3
"""HTTP TRACE method mock.

TRACE_MODE
  vuln     TRACE answers 200 message/http and echoes the request; other methods behave normally
  patched  TRACE answers 405
  echo     every method echoes the request (the GET control must catch it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TRACE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _echo(self):
        raw = self.requestline + "\r\n" + "".join(k + ": " + v + "\r\n" for k, v in self.headers.items()) + "\r\n"
        self._send(200, raw, "message/http")

    def do_GET(self):
        if MODE == "echo":
            return self._echo()
        self._send(200, "<html><body>Welcome</body></html>")

    def do_TRACE(self):
        if MODE in ("vuln", "echo"):
            return self._echo()
        self._send(405, "Method Not Allowed")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
