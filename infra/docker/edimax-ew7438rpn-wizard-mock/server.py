#!/usr/bin/env python3
"""Edimax EW-7438RPn wizard_reboot.asp mock (CVE-2020-37150). EDIMAX_MODE: vuln | patched | catchall."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("EDIMAX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Boa/0.94.14rc21"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    PAGE = ('<html><script>var showSSID = "noctis-mock";</script><script>'
            'document.write(\'<font class=\\"textcolor\\">\'+"mock-wifi-key"+\'</font>\');</script></html>')

    def do_GET(self):
        if MODE == "catchall" or (MODE == "vuln" and self.path == "/wizard_reboot.asp"):
            return self._send(200, self.PAGE)
        self._send(401, "Unauthorized")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
