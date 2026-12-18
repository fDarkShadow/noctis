#!/usr/bin/env python3
"""Manx admin/login.php path-info XSS mock.

MX_MODE:
  vuln     <MX_DIR>/admin/login.php[/<info>] writes the decoded path info unencoded into the form action
  patched  the path info is HTML-encoded
  echo     every .php path under admin/ writes it unencoded (control must suppress)
  nologin  like vuln but admin/login.php without path info answers 404 (gate must stop)
MX_DIR: installation directory (default: /manx)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("MX_MODE", "patched")
BASE = os.environ.get("MX_DIR", "/manx").rstrip("/")
ADMIN = BASE + "/admin/"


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

    def do_GET(self):
        path = unquote(self.path)
        script, sep, info = path.partition(".php")
        page = script + sep
        ok = page == ADMIN + "login.php" or (MODE == "echo" and page.startswith(ADMIN) and sep)
        if MODE == "nologin" and info == "":
            ok = False
        if ok:
            if MODE == "patched":
                info = html.escape(info)
            info = info[1:] if info.startswith("/") else info
            self._send(200, "<html><body><form action=\"%s\" method=\"post\"><input name=\"user\"></form></body></html>" % info)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
