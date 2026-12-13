#!/usr/bin/env python3
"""JUNG Smart Visu Server double-encoded traversal mock (route on the raw request line).

JUNG_SV_MODE:
  vuln     /start/index shows the product title; the double-encoded traversal returns /etc/passwd
  patched  same title; the traversal is refused (400)
  echo     honeypot: title shown, every /SV-Home/ request returns the same passwd text
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("JUNG_SV_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
INDEX = "<html><head><title>JUNG - Smart Visu Server</title></head><body>Smart Visu Server</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline.split(" ")[1]
        if raw == "/start/index":
            return self._send(200, INDEX, "text/html")
        if not raw.startswith("/SV-Home//..%252f"):
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, PASSWD)
        if MODE == "vuln" and raw.endswith("%252fetc/passwd"):
            return self._send(200, PASSWD)
        self._send(400 if MODE == "patched" else 404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
