#!/usr/bin/env python3
"""Sourcefire Defense Center ComparisonViewer/report.cgi file read mock (routes on the raw request line).

SOURCEFIRE_LFI_MODE:
  vuln     /ComparisonViewer/report.cgi?file=<../ x5>etc/passwd returns /etc/passwd, other files nothing
  patched  traversal refused (403)
  echo     honeypot: every request returns a Sourcefire page followed by the same passwd text
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SOURCEFIRE_LFI_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
LOGIN = "<html><head><title>Sourcefire Inc - Login</title></head><body>Defense Center</body></html>"
PREFIX = "/ComparisonViewer/report.cgi?file="


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline.split(" ")[1]
        if MODE == "echo":
            return self._send(200, LOGIN + "\n" + PASSWD)
        if raw == "/login.cgi":
            return self._send(200, LOGIN)
        if not raw.startswith(PREFIX):
            return self._send(404, "Not found")
        if MODE == "vuln" and raw == PREFIX + "../" * 5 + "etc/passwd":
            return self._send(200, PASSWD)
        self._send(403 if MODE == "patched" else 200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
