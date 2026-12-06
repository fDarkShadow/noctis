#!/usr/bin/env python3
"""Humax HG100R mock — GatewaySettings.bin backup download (CVE-2017-7315/7317)
and reflected XSS on the 404 page (CVE-2017-7316).

HUMAX_MODE:
  vuln       backup served without auth; 404 page reflects the decoded path raw
  patched    backup requires auth (302 to login); 404 page escapes the path
  html_page  backup URL answers 200 with the download headers but an HTML
             login page body (must not be reported)
  backup_only  backup served without auth; 404 page escapes the path
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("HUMAX_MODE", "patched")

# Fake backup: binary framing + plaintext account records (dummy values).
BACKUP = (
    b"\x00\x00\x01\x2cHG100R\x00\x02\x00\x00"
    b"\x10username\x00admin\x00password\x00noctis-dummy-1\x00"
    b"\x10username\x00root\x00password\x00noctis-dummy-2\x00"
    b"\xff\x00\x00\x00"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "httpd"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _not_found(self):
        path = unquote(self.path)
        if MODE != "vuln":
            path = html.escape(path)
        self._send(404, "<html><head><title>404 Not Found</title></head><body>"
                        "<h1>Not Found</h1><p>The requested URL " + path +
                        " was not found on this server.</p></body></html>")

    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == "/view/basic/GatewaySettings.bin":
            dl = {"Content-disposition": "attachment; filename=GatewaySettings.bin"}
            if MODE in ("vuln", "backup_only"):
                self._send(200, BACKUP, "application/x-download", dl)
            elif MODE == "html_page":
                self._send(200, "<html><body><form action=\"/goform/login\">Login</form></body></html>",
                           "application/x-download", dl)
            else:
                self.send_response(302)
                self.send_header("Location", "/login.asp")
                self.send_header("Content-Length", "0")
                self.end_headers()
        elif p in ("/", "/login.asp"):
            self._send(200, "<html><head><title>HUMAX HG100R</title></head><body>Login</body></html>")
        else:
            self._not_found()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
