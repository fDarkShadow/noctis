#!/usr/bin/env python3
"""phpShop front controller mock (no CVE).

GET <dir>/?page=<module>/<page>   page footer names phpShop and prints the decoded query string

PSX_MODE:
  vuln     query string printed unencoded
  patched  query string HTML-escaped
  echo     reflector without the product page: every path answers 200 and prints the raw request line plus the decoded
           query unencoded (the request line carries "/phpshop/" when the feed probes that directory)
PSX_DIR: application folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PSX_MODE", "patched")
DIR = os.environ.get("PSX_DIR", "")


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
        q = unquote(u.query)
        if MODE == "echo":
            return self._send(200, "<html><body><pre>%s\n%s</pre></body></html>" % (self.requestline, q))
        if u.path not in (DIR + "/", DIR + "/index.php"):
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        if MODE != "vuln":
            q = html.escape(q)
        self._send(200, '<html><body><h2>Shop</h2><form action="?%s"></form><p>Powered by phpShop</p></body></html>' % q)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
