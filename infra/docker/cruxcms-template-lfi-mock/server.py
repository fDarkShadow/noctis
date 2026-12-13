#!/usr/bin/env python3
"""CruxCMS includes/template.php style LFI mock (routes on the raw request line).

CRUXCMS_LFI_MODE:
  vuln     /cruxcms/includes/template.php?style=<../ x15>etc/passwd%00 returns /etc/passwd, other files nothing
  patched  traversal refused (403)
  echo     honeypot: every request under the path returns the same passwd text
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CRUXCMS_LFI_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
PREFIX = "/cruxcms/includes/template.php?style="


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
        if not raw.startswith(PREFIX):
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, PASSWD)
        if MODE == "vuln" and raw == PREFIX + "../" * 15 + "etc/passwd%00":
            return self._send(200, PASSWD)
        self._send(403 if MODE == "patched" else 200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
