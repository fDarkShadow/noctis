#!/usr/bin/env python3
"""FotoWeb login to XSS mock (no CVE).

FWB_MODE
  vuln      /views/login (also under /fotoweb) puts the to parameter into an inline script string unescaped; other pages do not
  patched   the value is cut at the first quote
  catchall  every request reflects the to value unescaped (the absent-page control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FWB_MODE", "patched")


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
        u = urlsplit(self.path)
        name = parse_qs(u.query).get("to", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html>Log in to FotoWeb >Password var s=\"" + name + "\";</html>")
        if u.path in ("/views/login", "/fotoweb/views/login"):
            shown = name if MODE == "vuln" else name.split('"')[0]
            return self._send(200, "<html>Log in to FotoWeb >Password var s=\"" + shown + "\";</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
