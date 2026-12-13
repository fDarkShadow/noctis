#!/usr/bin/env python3
"""POSH portal/login.php "message" reflection mock.

POSH_MODE
  vuln     login.php writes message unescaped inside a script block; other paths 404
  patched  message is escaped
  echo     every path writes the message unescaped (the absent-page control must catch it)
"""
import os, html
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("POSH_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def page(self, msg):
        return "<html><body><script>var m=(\"" + msg + "\");</script></body></html>"

    def do_GET(self):
        u = urlparse(self.path)
        msg = parse_qs(u.query).get("message", [""])[0]
        if MODE == "echo":
            return self._send(200, self.page(msg))
        if u.path.endswith("/portal/login.php"):
            return self._send(200, self.page(msg if MODE == "vuln" else html.escape(msg)))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
