#!/usr/bin/env python3
"""phpMyAdmin phpinfo.php mock (CVE-2010-4481).

vuln:    phpinfo.php prints a PHP information page without login; index.php is phpMyAdmin.
patched: phpinfo.php removed (404); index.php is phpMyAdmin.
nopma:   decoy — a phpinfo.php page exists but index.php is not phpMyAdmin.
Env: PMA_MODE vuln|patched|nopma, PMA_BASE install dir ("" = web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PMA_MODE", "patched")
BASE = os.environ.get("PMA_BASE", "").rstrip("/")
LOGIN = ("<html><head><title>phpMyAdmin</title></head><body><form method='post' "
         "action='index.php'><input name='pma_username'><input type='password' "
         "name='pma_password'></form></body></html>")
INFO = ("<html><head><title>phpinfo()</title></head><body><h1 class='p'>PHP Version 5.3.3</h1>"
        "<h2><a name='module_core'>PHP Core</a></h2><h2>Configuration</h2>"
        "<table><tr><td>allow_url_fopen</td><td>On</td></tr></table></body></html>")
NOTFOUND = "<html><body><h1>Not Found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == BASE + "/phpinfo.php" and MODE in ("vuln", "nopma"):
            self._send(200, INFO)
        elif p == BASE + "/index.php" and MODE in ("vuln", "patched"):
            self._send(200, LOGIN)
        else:
            self._send(404, NOTFOUND)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
