#!/usr/bin/env python3
"""Lexmark Printer Detection (HTTP) mock (no CVE).

GET /

LXP_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
  alt      title written Lexmark&#032;<model>, firmware only on /webglue (NASL fallback)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LXP_MODE", "patched")
PAGE = "<html><head><title>Lexmark MS821dn</title></head><body>Lexmark</body></html>"
PAGE_ENT = "<html><head><title>Lexmark&#032;CX522ade</title></head><body>Lexmark</body></html>"
DEVINFO = "<html><body><table><tr><td><p>Base</p></td><td><p> =  LW63.GM2.P641-0 </p></td></tr></table></body></html>"
STATUS = '<html><body>Firmware Level: <span class="untranslated">CXTMH.074.201</span></body></html>'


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "alt":
                return self._send(200, PAGE_ENT)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        elif path == "/cgi-bin/dynamic/printer/config/reports/deviceinfo.html":
            if MODE == "vuln" and "lexlang=0" in self.headers.get("Cookie", ""):
                return self._send(200, DEVINFO)
        elif path == "/webglue/content" and "c=%2FStatus" in self.path:
            if MODE == "alt":
                return self._send(200, STATUS)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
