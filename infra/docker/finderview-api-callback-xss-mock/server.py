#!/usr/bin/env python3
"""FinderView api.php callback mock (no CVE).

GET <dir>/api.php?callback=<v>   JSONP-style reply listing README.md, callback printed as is

FVW_MODE:
  vuln     callback is printed unencoded
  patched  callback is HTML-escaped
  echo     honeypot: every path prints every query value unencoded (no listing)
FVW_DIR: application folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("FVW_MODE", "patched")
DIR = os.environ.get("FVW_DIR", "")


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
        params = dict(parse_qsl(u.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        if u.path != DIR + "/api.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        cb = params.get("callback", "")
        if MODE != "vuln":
            cb = html.escape(cb)
        self._send(200, "%s({\"files\": [\"README.md\", \"docs\"]})" % cb)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
