#!/usr/bin/env python3
"""PRTG login errormsg XSS mock. PRTG_MODE: vuln (raw "errormsg" written into /public/login.htm), patched
(HTML-escaped), echo (the raw value on every /public/ page -> witness suppresses)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("PRTG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, query):
        v = (parse_qs(query).get("errormsg") or [""])[0]
        if MODE == "patched":
            v = escape(v, quote=True)
        return "<html><head><title>PRTG Network Monitor</title></head><body>PRTG Network Monitor login<div class=\"err\">%s</div></body></html>" % v

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo" and u.path.startswith("/public/"):
            return self._send(200, self._page(u.query))
        if u.path != "/public/login.htm":
            return self._send(404, "Not found")
        self._send(200, self._page(u.query))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
