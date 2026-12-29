#!/usr/bin/env python3
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("PSP_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/PSP/app/PSP_Start.asp":
            name = "Intranet portal" if MODE == "other" else "Print Shop Pro Webdesk 18.34"
            return self._send(200, "<title>%s</title>" % name)
        if url.path == "/PSP/app/web/reg/reg_display.asp":
            value = parse_qs(url.query).get("LoginID", [""])[0]
            if MODE not in ("vuln", "other"):
                value = html.escape(value)
            return self._send(200, '<input type="hidden" name="LoginID" value="%s">' % value)
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
