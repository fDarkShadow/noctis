#!/usr/bin/env python3
"""Seowon Intech router system_config.cgi file inclusion mock.

Pure simulation (no file I/O): /cgi-bin/system_config.cgi?file_name=<path> "reads" /etc/passwd when the path is
/etc/passwd.

SEOWON_MODE
  vuln       file_name=/etc/passwd returns an account line; other files return "No such file".
  patched    system_config.cgi no longer opens arbitrary files.
  honeypot   not this bug: every file value returns the account line (the random-file control must
             suppress the finding).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SEOWON_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nadmin:x:1000:1000::/home/admin:/bin/sh\n"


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
        parts = urlsplit(self.path)
        if parts.path != "/cgi-bin/system_config.cgi":
            self._send(404, "Not found")
            return
        f = parse_qs(parts.query).get("file_name", [""])[0]
        if MODE == "honeypot" or (MODE == "vuln" and f == "/etc/passwd"):
            self._send(200, PASSWD)
        elif MODE == "vuln":
            self._send(200, "No such file\n")
        else:
            self._send(403, "Forbidden")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
