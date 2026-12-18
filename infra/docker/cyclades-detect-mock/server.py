#!/usr/bin/env python3
"""Cyclades console server web interface detection mock (no CVE).

CYD_MODE:
  vuln     /home.asp: Welcome to the Cyclades page with model, hostname and firmware
  guest    only /logon.php?redirect=index.php&nouser=1 answers (fallback path)
  patched  404 everywhere
  echo     every path returns the page (control must suppress it)
  partial  /home.asp answers 200 without the marker
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CYD_MODE", "patched")
PAGE = ('<html><head><title>Cyclades</title></head><body><h1>Welcome to the Cyclades</h1>\n'
        '<td class="is"><center>ACS32</center></td>\n'
        '<td class="is"><center>acs-lab</center></td>\n'
        '<td class="is"><center>V_3.3.0-1 Jan 2012</center></td>\n</body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        sp = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, PAGE)
        if sp.path == "/home.asp":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        if sp.path == "/logon.php" and MODE == "guest" and "nouser=1" in sp.query:
            return self._send(200, PAGE)
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
