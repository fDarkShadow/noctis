#!/usr/bin/env python3
"""IIS 5.0 sample Form_JScript.asp mock.

IIS_MODE:
  vuln     /iissamples/sdk/asp/interaction/Form_JScript.asp answers 200, other paths 404
  patched  everything is 404
  all200   every path answers 200 (control must suppress)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("IIS_MODE", "patched")
PAGE = "/iissamples/sdk/asp/interaction/Form_JScript.asp"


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
        path = self.path.split("?", 1)[0]
        if MODE == "all200" or (MODE == "vuln" and path == PAGE):
            self._send(200, "<html><body><form><input name=\"FirstName\"></form></body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
