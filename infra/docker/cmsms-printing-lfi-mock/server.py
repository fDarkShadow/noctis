#!/usr/bin/env python3
"""CMS Made Simple mock — /cmsms/modules/Printing/output.php?url=<base64 path> local file inclusion.

CMSP_MODE:
  vuln     url=base64("/etc/passwd") returns the passwd content, other paths a failed-open warning
  patched  the url parameter is ignored (blank page)
  always   any request returns passwd content (echo/honeypot, must stay clean)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("CMSP_MODE", "patched")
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
        u = urlsplit(self.path)
        if u.path != "/cmsms/modules/Printing/output.php":
            return self._send(404, "Not found")
        if MODE == "always":
            return self._send(200, PASSWD)
        if MODE == "vuln":
            raw = parse_qs(u.query).get("url", [""])[0]
            try:
                path = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("latin-1")
            except Exception:
                path = ""
            if path == "/etc/passwd":
                return self._send(200, PASSWD)
            return self._send(200, "Warning: fopen(%s): failed to open stream" % path)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
