#!/usr/bin/env python3
"""NeoBill install/index.php language cookie LFI mock (the cookie is matched byte for byte).

NEOBILL_MODE:
  vuln     /install/index.php with Cookie language=<../ x15>etc/passwd%00 returns /etc/passwd, other values nothing
  patched  a language cookie holding ../ is ignored (the install page is returned)
  echo     honeypot: every request returns the install page followed by the same passwd text
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NEOBILL_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
PAGE = "<html><head><title>NeoBill :: Open Source Customer Management and Billing Software for Web Hosts</title></head><body>Install</body></html>"
COOKIE = "language=" + "../" * 15 + "etc/passwd%00"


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
        if MODE == "echo":
            return self._send(200, PAGE + "\n" + PASSWD)
        if self.path != "/install/index.php":
            return self._send(404, "Not found")
        if MODE == "vuln" and self.headers.get("Cookie") == COOKIE:
            return self._send(200, PAGE + "\n" + PASSWD)
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
