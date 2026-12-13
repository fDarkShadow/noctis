#!/usr/bin/env python3
"""WordPress Kento Post View Counter kento_pvc_geo reflected XSS mock.

KENTO_MODE:
  vuln     POST /wordpress/wp-admin/admin-ajax.php action=kento_pvc_top_geo reflects kento_pvc_geo unescaped
  patched  kento_pvc_geo is HTML-escaped
  echo     honeypot: every POST answers its own body
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("KENTO_MODE", "patched")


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
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace")
        form = parse_qs(raw)
        if MODE == "echo":
            return self._send(200, raw)
        if urlsplit(self.path).path != "/wordpress/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if form.get("action", [""])[0] != "kento_pvc_top_geo":
            return self._send(200, "0")
        geo = form.get("kento_pvc_geo", [""])[0]
        self._send(200, "<div>" + (geo if MODE == "vuln" else html.escape(geo)) + "</div>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
