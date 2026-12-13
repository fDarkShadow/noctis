#!/usr/bin/env python3
"""REDDOXX download.php traversal mock (route on the raw request line, no path normalisation).

REDDOXX_MODE:
  vuln     the traversal returns /etc/passwd; unknown files give an empty 404
  patched  download.php refuses any ../ (400)
  echo     honeypot: every download.php request returns the same passwd text
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("REDDOXX_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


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
        if not raw.startswith("/download.php?file="):
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, PASSWD)
        if MODE == "vuln" and "/../" in raw and raw.endswith("/etc/passwd"):
            return self._send(200, PASSWD)
        self._send(400 if MODE == "patched" else 404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
