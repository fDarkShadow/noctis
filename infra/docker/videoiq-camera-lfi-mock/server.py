#!/usr/bin/env python3
"""VideoIQ camera web server path traversal mock.

Pure simulation (no file I/O): a request path made of backslash-dot-dot-slash segments "reads" /etc/passwd when it ends
with etc/passwd.

VIDEOIQLFI_MODE
  vuln       the traversal to etc/passwd returns an account line; other files return 404.
  patched    the web server rejects such paths (403).
  honeypot   not this bug: every traversal path returns the account line (the random-file control must
             suppress the finding).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VIDEOIQLFI_MODE", "patched")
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
        p = self.path
        if "\\../" not in p:
            self._send(404, "Not found")
            return
        if MODE == "honeypot" or (MODE == "vuln" and p.endswith("etc/passwd")):
            self._send(200, PASSWD)
        elif MODE == "vuln":
            self._send(404, "No such file\n")
        else:
            self._send(403, "Forbidden")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
