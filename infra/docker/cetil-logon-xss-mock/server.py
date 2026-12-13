#!/usr/bin/env python3
"""CETIL logon_senha.asp UID XSS mock under /cetil.

CETIL_MODE:
  vuln     POST /cetil/logon_senha.asp writes the UID field unescaped
  patched  UID is HTML-escaped
  echo     honeypot: every POST under /cetil/ writes the UID field back (control suppresses)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CETIL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @staticmethod
    def _page(uid):
        return "<html><head><title>x</title></head><body><h1>>CETIL - Login</h1><form method=\"post\">UID: %s</form></body></html>" % uid

    def do_GET(self):
        if urlsplit(self.path).path == "/cetil/logon_senha.asp":
            return self._send(200, self._page(""))
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        p = urlsplit(self.path).path
        if p == "/cetil/logon_senha.asp" or (MODE == "echo" and p.startswith("/cetil/")):
            uid = (parse_qs(body).get("UID") or [""])[0]
            if MODE == "patched":
                uid = html.escape(uid, quote=True)
            return self._send(200, self._page(uid))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
