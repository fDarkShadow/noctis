#!/usr/bin/env python3
"""MPC-HC web interface mock — browser.html path reflected XSS.

MPCHC_MODE:
  vuln     the path parameter is written into the page unescaped
  patched  the path parameter is HTML-encoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MPCHC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", "MPC-HC WebServer")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, path):
        return ("<html><head><title>MPC-HC WebServer - File Browser</title></head><body>"
                "<p>MPC-HC WebServer</p><h3>File Browser</h3><table><tr><td>Directory</td><td>%s</td></tr></table>"
                "</body></html>" % path)

    def do_GET(self):
        u = urlsplit(self.path)
        path = parse_qs(u.query, keep_blank_values=True).get("path", [""])[0]
        if u.path == "/browser.html":
            return self._send(200, self._page(path if MODE == "vuln" else html.escape(path)))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
