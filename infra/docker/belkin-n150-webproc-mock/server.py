#!/usr/bin/env python3
"""Belkin N150 /cgi-bin/webproc reflected XSS mock (no CVE).

BELKIN_MODE
  vuln      POST /cgi-bin/webproc echoes the Language value into the page unescaped (Server: mini_httpd)
  patched   the value is HTML-escaped
  catchall  every POST path echoes the body unescaped (the unknown-script control must keep it clean)
"""
import html
import os
from urllib.parse import parse_qsl
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BELKIN_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", "mini_httpd/1.19 19dec2003")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(n).decode("latin-1")
        fields = dict(parse_qsl(raw, keep_blank_values=True))
        lang = fields.get(":InternetGatewayDevice.DeviceInfo.X_TWSZ-COM_Language", "")
        page = '<html><input name="lang" value="%s"></html>'
        if MODE == "catchall":
            self._send(200, page % lang)
        elif self.path == "/cgi-bin/webproc":
            self._send(200, page % (lang if MODE == "vuln" else html.escape(lang)))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
