#!/usr/bin/env python3
"""D-Link webproc errorpage file disclosure mock (no CVE).

DWE_MODE
  vuln      POST /cgi-bin/webproc with errorpage=../ x12 + etc/passwd returns a passwd listing
  patched   the traversal is not followed (login failed page)
  catchall  every POST returns a passwd listing (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DWE_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"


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
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(n).decode(errors="replace")
        if self.path != "/cgi-bin/webproc":
            return self._send(404, "Not found")
        if MODE == "catchall":
            return self._send(200, PASSWD)
        if MODE == "vuln" and "errorpage=" + "../" * 12 + "etc/passwd%00" in data:
            return self._send(200, PASSWD)
        self._send(200, "<html>login failed</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
