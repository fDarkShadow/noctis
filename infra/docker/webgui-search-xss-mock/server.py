#!/usr/bin/env python3
"""WebGUI mock — /WebGUI/style-underground/search page and the multipart search POST.

WGS_MODE:
  vuln     keywords is printed raw
  patched  keywords is HTML-escaped
  always   every request returns a page mirroring the raw request line and body (echo/honeypot, must stay clean)
"""
import html
import re
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

MODE = os.environ.get("WGS_MODE", "patched")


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
        if MODE == "always":
            return self._send(200, "<html><body>%s</body></html>" % self.path)
        if self.path.split("?")[0] == "/WebGUI/style-underground/search":
            return self._send(200, "<html><body><h2>>WebGUI Links<</h2></body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        data = self.rfile.read(n).decode("utf-8", "replace")
        if MODE == "always":
            return self._send(200, "<html><body>%s %s</body></html>" % (self.path, data))
        if self.path == "/WebGUI/style-underground/search":
            m = re.search(r'name="keywords"\r\n\r\n(.*?)\r\n--', data, re.S)
            v = m.group(1) if m else ""
            if MODE != "vuln":
                v = html.escape(v)
            return self._send(200, "<html><body><input type=\"text\" value=\"%s\"></body></html>" % v)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
