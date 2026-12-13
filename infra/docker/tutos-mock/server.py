#!/usr/bin/env python3
"""TUTOS mock — php/admin/phpinfo.php information disclosure (CVE-2008-0149).

Modes (TUTOS_MODE):
  vuln      <dir>/php/admin/phpinfo.php returns phpinfo() output, else 404.
  patched   the script is removed (404).
  catchall  honeypot: every path returns the same phpinfo() page.
TUTOS_DIR (default "") is the install directory, e.g. "/tutos".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("TUTOS_MODE", "patched")
DIR = os.environ.get("TUTOS_DIR", "").rstrip("/")

PHPINFO = """<!DOCTYPE html><html><head><title>phpinfo()</title></head><body>
<h1 class="p">PHP Version 7.4.33</h1>
<table><tr><td>This program makes use of the Zend Scripting Language Engine:<br />Zend Engine v3.4.0</td></tr>
<tr><td>Configuration File (php.ini) Path</td><td>/usr/local/etc/php</td></tr></table></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall" or (MODE == "vuln" and path == DIR + "/php/admin/phpinfo.php"):
            self._send(200, PHPINFO)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
