#!/usr/bin/env python3
"""GarrettCom Magnum switch getSystemInformation mock (no CVE).

GC_MODE:
  vuln      <dir>/gc/service.php?a=getSystemInformation&key=GoodKey returns sysversion + serialnumber
  patched   the same request requires authentication (302 to the login page)
  catchall  every path returns the system information XML (the control must keep it clean)
GC_DIR: install folder, default "" (web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GC_MODE", "patched")
DIR = os.environ.get("GC_DIR", "").rstrip("/")
XML = '<?xml version="1.0"?><system><sysversion val="4.6.0"/><serialnumber val="MOCK123456"/></system>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query)
        if MODE == "catchall":
            self._send(200, XML)
        elif parts.path == DIR + "/gc/service.php" and q.get("a") == ["getSystemInformation"]:
            if MODE == "vuln" and q.get("key") == ["GoodKey"]:
                self._send(200, XML)
            else:
                self._send(302, "", {"Location": "/gc/login.php"})
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
