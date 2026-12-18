#!/usr/bin/env python3
"""AVM FRITZ!WLAN Repeater web interface mock (no CVE).

GET /

FRW_MODE
  vuln     the start page names the repeater and carries the GUI marker
  patched  another page (no FRITZ!WLAN Repeater)
  echo     every path returns the repeater page (control must suppress it)
  partial  repeater name without any interface marker (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FRW_MODE", "patched")
PAGE = ('<html><head><title>FRITZ!WLAN Repeater 1750E</title></head><body>'
        '<script>var data = {"GUI_IS_REPEATER":true,"bluBarTitle":"FRITZ!WLAN Repeater 1750E"};</script></body></html>')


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><body>FRITZ!WLAN Repeater</body></html>")
            return self._send(200, "<html><body>Router</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
