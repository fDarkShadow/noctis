#!/usr/bin/env python3
"""FreeWebshop 2.2.9 mock: index.php?page=browse reflects the searchfor parameter.

FWS_XSS_MODE:
  vuln     searchfor is written unescaped into the browse page
  patched  searchfor is HTML-escaped
  echo     honeypot: the FreeWebshop page reflects every parameter unescaped (control must reject it)
FWS_DIR  shop folder, default "" (web root).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("FWS_XSS_MODE", "patched")
DIR = os.environ.get("FWS_DIR", "")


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
        if u.path != DIR + "/index.php":
            return self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        params = dict(parse_qsl(u.query, keep_blank_values=True))
        foot = "<p>Powered by FreeWebshop.org</p>"
        if MODE == "echo":
            shown = "".join("<p>%s=%s</p>" % (k, v) for k, v in params.items())
            return self._send(200, "<html><body>%s%s</body></html>" % (shown, foot))
        if params.get("page") == "browse" and "searchfor" in params:
            v = params["searchfor"]
            shown = v if MODE == "vuln" else html.escape(v)
            return self._send(200, "<html><body>Search results for: %s%s</body></html>" % (shown, foot))
        self._send(200, "<html><body>Welcome%s</body></html>" % foot)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
