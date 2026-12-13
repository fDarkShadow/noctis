#!/usr/bin/env python3
"""ZeroShell kerbynet Render traversal mock (route on the raw request line).

ZEROSHELL_LFI_MODE:
  vuln     / shows the ZeroShell title; Render with ../../../etc/passwd returns /etc/passwd, other files nothing
  patched  same title; the Render action refuses traversal (403)
  echo     honeypot: title shown, every Render request returns the same passwd text
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ZEROSHELL_LFI_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
INDEX = "<html><head><title>ZeroShell - Net Services</title></head><body>ZeroShell</body></html>"
PREFIX = "/cgi-bin/kerbynet?Section=NoAuthREQ&Action=Render&Object=../../../"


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
        if raw == "/":
            return self._send(200, INDEX, "text/html")
        if not raw.startswith(PREFIX):
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, PASSWD)
        if MODE == "vuln" and raw == PREFIX + "etc/passwd":
            return self._send(200, PASSWD)
        self._send(403 if MODE == "patched" else 200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
