#!/usr/bin/env python3
"""DedeCMS plus/carbuyaction.php mock.

CARBUY_MODE:
  vuln      code=../../plus/ad_js runs ad_js ("Request Error!"); a missing file gives an empty reply
  patched   the allow-list refusal for every code outside alipay, bank, cod, yeepay
  catchall  other product answering "Request Error!" to every request
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CARBUY_MODE", "patched")
PREFIX = "/plus/carbuyaction.php?dopost=return&code="


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, " Request Error! ")
        if not self.path.startswith(PREFIX):
            return self._send(404, "Not found")
        code = self.path[len(PREFIX):]
        if MODE == "vuln":
            return self._send(200, " Request Error! " if code == "../../plus/ad_js" else "")
        self._send(200, "Error:File Type Can't Recognized!")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
