#!/usr/bin/env python3
"""AMSI download.php arbitrary file read mock (no CVE).

AMS_MODE
  vuln      /amsi/download.php answers 200; ?file=etc/passwd (or /etc/passwd) returns passwd content
  patched   the file parameter is confined (404 for any file)
  catchall  every path returns passwd content (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AMS_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\namsi_web:x:1001:1001::/home/amsi_web:/bin/sh\n"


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
        if MODE == "catchall":
            return self._send(200, PASSWD)
        u = urlsplit(self.path)
        if u.path != "/amsi/download.php":
            return self._send(404, "Not found")
        f = parse_qs(u.query).get("file", [""])[0]
        if not f:
            return self._send(200, "<html>download</html>")
        if MODE == "vuln" and f in ("etc/passwd", "/etc/passwd"):
            return self._send(200, PASSWD)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
