#!/usr/bin/env python3
"""Plone PloneFormGen @@gpg_services/encrypt mock (HTTP:80 + HTTPS:443).

PLONE_MODE:
  vuln     recipient_key_id reaches a shell (emulated): `&` starts a command; `echo` with
           $((A-B)) or `expr A - B` in backticks is computed. Only under /plone.
  patched  view rejects the key id (400), nothing executes
  echo     reflects the whole query string in the page, executes nothing
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("PLONE_MODE", "patched")
ARITH = re.compile(r"\$\(\((\d+)-(\d+)\)\)")
EXPR = re.compile(r"`expr\s+(\d+)\s+-\s+(\d+)`")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/plone/@@gpg_services/encrypt":
            return self._send(404, "<html>Not found</html>")
        key = parse_qs(u.query, keep_blank_values=True).get("recipient_key_id", [""])[0]
        if MODE == "echo":
            return self._send(200, "<html>gpg: key not found: " + u.query + "</html>")
        if MODE != "vuln":
            return self._send(400, "<html>invalid key id</html>")
        out = ""
        if key.startswith("&echo "):
            arg = key[6:]
            arg = ARITH.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), arg)
            arg = EXPR.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), arg)
            out = arg
        self._send(200, "<html>gpg: error\n" + out + "\n</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
