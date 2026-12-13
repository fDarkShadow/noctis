#!/usr/bin/env python3
"""Snif file browser mock (no CVE) — version footer on index.php.

GET <dir>/index.php   (dir: "", /snif)

SNIF_MODE
  vuln     footer "snif 1.2.4  &copy; ... Kai Blankenhorn" (affected release)
  patched  footer of a fixed release (snif 1.2.5)
  nodev    affected version without the author name (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SNIF_MODE", "patched")
VULN = '<html><body><p>files</p><div id="f">snif 1.2.4  &copy; 2002 <a href="http://x.invalid">Kai Blankenhorn</a></div></body></html>'
FIXED = VULN.replace("1.2.4", "1.2.5")
NODEV = VULN.replace("Kai Blankenhorn", "someone")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path.startswith("/snif/"):
            path = path[len("/snif"):]
        if path != "/index.php":
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, VULN)
        if MODE == "nodev":
            return self._send(200, NODEV)
        self._send(200, FIXED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
