#!/usr/bin/env python3
"""Echelon i.LON web interface detection mock (no CVE).

ILOND_MODE:
  vuln     /index.htm: i.LON 600 index page linking forms/Echelon/SystemInfo.htm
  vuln100  /index.htm: i.LON 100 Internet Server variant
  patched  404 everywhere
  echo     every path returns the index page (control must suppress it)
  partial  /index.htm answers 200 with the title but without the SystemInfo link
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ILOND_MODE", "patched")
PAGE = ('<html><head><title>i.LON 600 LonWorks/IP Server</title></head>'
        '<body><a href="forms/Echelon/SystemInfo.htm">System Info</a></body></html>')
PAGE100 = PAGE.replace("i.LON 600 LonWorks/IP Server", "i.LON 100 Internet Server")
PARTIAL = '<html><head><title>i.LON 600 LonWorks/IP Server</title></head><body>Welcome</body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/index.htm":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "vuln100":
                return self._send(200, PAGE100)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
