#!/usr/bin/env python3
"""ContentKeeper mimencode CGI mock (CVE-2009-20011). Only the decode of a posted body is emulated: nothing
is written or executed.

CK_MODE:
  vuln     POST /cgi-bin/ck/mimencode?-u returns the decoded body (CGI header block stripped)
  patched  the CGI is refused with 403
  echo     honeypot: returns the posted body unchanged
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path != "/cgi-bin/ck/mimencode?-u":
            return self._send(404, b"Not found")
        if MODE == "patched":
            return self._send(403, b"Forbidden")
        if MODE == "echo":
            return self._send(200, data)
        out = base64.b64decode(data)
        self._send(200, out.split(b"\r\n\r\n", 1)[-1])

    def do_GET(self):
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
