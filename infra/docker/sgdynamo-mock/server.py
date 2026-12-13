#!/usr/bin/env python3
"""SGDynamo (sgdynamo.exe) mock — HTNAME reflected XSS (CVE-2002-0375).

SGDYNAMO_MODE
  vuln     the HTNAME value is printed raw in the error page.
  patched  HTNAME is HTML-encoded.
  reflect  every unknown .exe page also echoes the query raw (generic
           reflector: the feed's control must make it report nothing).
The CGI answers under /, /cgi-bin, /scripts and /cgi-local.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("SGDYNAMO_MODE", "patched")
PATHS = ("/sgdynamo.exe", "/cgi-bin/sgdynamo.exe", "/scripts/sgdynamo.exe", "/cgi-local/sgdynamo.exe")

PAGE = "<html><head><title>SGDynamo</title></head><body><h2>SGDynamo</h2><p>Template %s could not be found.</p></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        val = q.get("HTNAME", [""])[0]
        if u.path in PATHS:
            self._send(200, PAGE % (val if MODE in ("vuln", "reflect") else html.escape(val)))
        elif MODE == "reflect" and u.path.endswith(".exe"):
            self._send(200, PAGE % val)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
