#!/usr/bin/env python3
"""Moxa ioLogik Devices Detection mock (no CVE).

GET /01.htm

MXL_MODE
  vuln     "Server: ioLogik Web Server" + info page (model, firmware)
  patched  nothing served (404, other Server header)
  echo     every path answers with the same page (control must suppress it)
  partial  /01.htm served with another Server header (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MXL_MODE", "patched")
PAGE = (
    "<HTML><BODY><TABLE><TR><TD>Model Name</TD><TD>ioLogik E1212</TD></TR>"
    "<TR><TD>Firmware Version</TD><TD>V1.16 Build15041517</TD></TR></TABLE></BODY></HTML>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "ioLogik Web Server" if MODE in ("vuln", "echo") else "Apache"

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
        if path == "/01.htm" and MODE in ("vuln", "partial"):
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
