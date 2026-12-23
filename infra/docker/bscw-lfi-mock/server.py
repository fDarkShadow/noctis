#!/usr/bin/env python3
"""OrbiTeam BSCW op=theme style_name traversal mock (CVE-2021-48017).

BSCW_MODE
  vuln     the passwd file is returned through style_name=../../etc/passwd
  patched  traversal refused
  blanket  honeypot: every theme request returns the passwd file
BSCW_PAGE  "other": the root page names no BSCW
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BSCW_MODE", "patched")
OTHER = os.environ.get("BSCW_PAGE", "") == "other"
PASSWD = "root:x:0:0:root:/root:/bin/sh\nbscw:x:100:100::/home/bscw:/bin/false\n"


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
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path in ("/", "/pub/bscw.cgi/"):
            title = "Intranet" if OTHER else "BSCW administrator"
            return self._send(200, f"<html><body><h1>{title}</h1></body></html>")
        if u.path.startswith("/pub/bscw.cgi/") and q.get("op") == ["theme"]:
            name = (q.get("style_name") or [""])[0]
            if MODE == "blanket" or (MODE == "vuln" and name.endswith("../etc/passwd")):
                return self._send(200, PASSWD, "text/plain")
            return self._send(404, "Theme not found")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
