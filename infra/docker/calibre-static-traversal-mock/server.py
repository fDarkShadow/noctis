#!/usr/bin/env python3
"""Calibre content server /static traversal mock.

CALIBRE_MODE
  vuln     /static/ paths with ../ return the target file (passwd/win.ini); absent files 404
  patched  traversal 404
  blanket  every path answers a passwd-like file (the absent-file control must catch it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CALIBRE_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        p = self.path
        if MODE == "blanket":
            return self._send(200, PASSWD)
        if MODE == "vuln" and p.startswith("/static/") and "../" in p:
            tail = p.rsplit("../", 1)[1]
            if tail == "etc/passwd.":
                return self._send(200, PASSWD)
            if tail == "windows/win.ini.":
                return self._send(200, WININI)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
