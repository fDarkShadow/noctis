#!/usr/bin/env python3
"""Titan FTP Server web interface detection mock (no CVE).

GET /

TITAN_FTP_DETECT_MODE
  vuln     Server: Titan FTP Server/<ver> and the Logon.aspx redirect body
  patched  generic server, 404
  header   Titan header but no Logon.aspx redirect body (FP guard)
  body     redirect body but another Server header (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("TITAN_FTP_DETECT_MODE", "patched")
REDIRECT = '<html><head><title>Object moved</title></head><body><h2>Object moved to <a href="/Logon.aspx">here</a>.</h2></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Titan FTP Server/10.47" if MODE in ("vuln", "header") else "Microsoft-IIS/10.0"

    def _send(self, code, body, loc=None):
        body = body.encode()
        self.send_response(code)
        if loc:
            self.send_header("Location", loc)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            if MODE in ("vuln", "body"):
                return self._send(302, REDIRECT, "/Logon.aspx")
            if MODE == "header":
                return self._send(200, "<html><body>Welcome</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
