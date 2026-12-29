#!/usr/bin/env python3
"""Subrion CMS web installer mock (CVE-2025-70958).

SUBRION_MODE: vuln (values printed raw) | patched (values encoded)
SUBRION_VARIANT: "" | subdir (under /subrion) | other (catch-all server echoing every request body)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SUBRION_MODE", "patched") == "vuln"
VARIANT = os.environ.get("SUBRION_VARIANT", "")
PREFIX = "/subrion" if VARIANT == "subdir" else ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _installer(self, form):
        def value(name):
            raw = form.get(name, [""])[0]
            return raw if VULN else html.escape(raw, quote=True)

        self._send(200, "<html><head><title>Configuration :: Subrion CMS Web Installer</title></head><body>"
                   '<form method="post">'
                   f'<input type="text" name="dbuser" id="dbuser" value="{value("dbuser")}">'
                   '<input type="password" name="dbpwd" id="dbpwd">'
                   f'<input type="text" name="dbname" id="dbname" value="{value("dbname")}">'
                   "</form></body></html>")

    def _route(self, body):
        if VARIANT == "other":
            self._send(200, "<html><title>Portal</title><body>" + body + "</body></html>")
        elif urlsplit(self.path).path == f"{PREFIX}/install/install/configuration/":
            self._installer(parse_qs(body))
        else:
            self._send(404, "Not found")

    def do_GET(self):
        self._route("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        self._route(self.rfile.read(min(length, 65536)).decode(errors="replace"))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
