#!/usr/bin/env python3
"""phpMyAdmin 3.5.2.2 trojaned server_sync.php mock (CVE-2012-5159).

vuln:    the backdoored tarball's server_sync.php evals the POSTed `c` parameter
         (a Content-Type: application/x-www-form-urlencoded request). The mock
         "evaluates" only `echo md5('<string>');` and prints the hash.
patched: a clean phpMyAdmin: server_sync.php shows the login page and ignores `c`.
reflect: a page that echoes the request body back (decoy: the hash is never in it).
Env: PMA_MODE vuln|patched|reflect, PMA_BASE install dir ("" = web root).
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PMA_MODE", "patched")
BASE = os.environ.get("PMA_BASE", "").rstrip("/")
SYNC = BASE + "/server_sync.php"
LOGIN = ("<html><head><title>phpMyAdmin</title></head><body><form method='post' "
         "action='index.php'><input name='pma_username'><input type='password' "
         "name='pma_password'></form></body></html>")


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
        if self.path.split("?", 1)[0] == SYNC:
            self._send(200, LOGIN)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin-1") if n else ""
        if self.path.split("?", 1)[0] != SYNC:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "reflect":
            self._send(200, "<html><body>" + body + "</body></html>")
            return
        if MODE == "vuln" and "urlencoded" in self.headers.get("Content-Type", ""):
            from urllib.parse import parse_qs
            code = parse_qs(body).get("c", [""])[0]
            m = re.fullmatch(r"\s*echo\s+md5\((['\"])([A-Za-z0-9]+)\1\)\s*;\s*", code)
            if m:
                self._send(200, hashlib.md5(m.group(2).encode()).hexdigest())
                return
            self._send(200, "")
            return
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
