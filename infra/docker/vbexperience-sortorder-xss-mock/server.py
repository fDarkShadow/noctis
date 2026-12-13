#!/usr/bin/env python3
"""vBExperience xperience.php "sortorder" reflection mock.

VBX_MODE
  vuln     xperience.php writes sortorder unescaped inside an attribute; other paths 404
  patched  sortorder is escaped
  echo     every path writes sortorder unescaped (the absent-page control must catch it)
"""
import os, html
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VBX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def page(self, so):
        return "<html><body><form><input type=\"hidden\" name=\"sortorder\" value=\"" + so + "\"></form></body></html>"

    def do_GET(self):
        u = urlparse(self.path)
        so = parse_qs(u.query).get("sortorder", [""])[0]
        if MODE == "echo":
            return self._send(200, self.page(so))
        if u.path.endswith("/xperience.php"):
            return self._send(200, self.page(so if MODE == "vuln" else html.escape(so)))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
