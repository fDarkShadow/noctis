#!/usr/bin/env python3
"""IlohaMail configuration files mock (no CVE).

GET <dir>/conf/conf.inc and <dir>/conf/mysqlrc.inc   (dir: "", /ilohamail, /IlohaMail, /webmail, /mail)

ILOC_MODE
  vuln     the two .inc files are served as plain PHP source
  patched  the conf directory is forbidden (403)
  blanket  honeypot: every path returns PHP-looking source
  text     200 plain text without PHP markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ILOC_MODE", "patched")
SRC = "<?php\n$SMTP_SERVER = 'smtp.example.invalid';\n$SMTP_USER = 'noctis';\n?>\n"
BASES = ("/ilohamail", "/IlohaMail", "/webmail", "/mail")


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
        path = urlsplit(self.path).path
        if MODE == "blanket":
            return self._send(200, SRC)
        for b in BASES:
            if path.startswith(b + "/"):
                path = path[len(b):]
        if path not in ("/conf/conf.inc", "/conf/mysqlrc.inc"):
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, SRC)
        if MODE == "text":
            return self._send(200, "nothing to see here")
        self._send(403, "Forbidden")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
