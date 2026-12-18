#!/usr/bin/env python3
"""BestShopPro nowosci.php str mock (no CVE).

GET <dir>/nowosci.php?str=<v>   str printed into the page

BSP_MODE:
  vuln     str is printed unencoded
  patched  str is HTML-escaped
  echo     honeypot: every path prints every query value unencoded 
BSP_DIR: application folder, default "" (web root); index.php carries the product signature; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("BSP_MODE", "patched")
DIR = os.environ.get("BSP_DIR", "")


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
        if u.path == DIR + "/index.php":
            return self._send(200, "<html><body><h1>Shop</h1><p>Powered by BST www.bst.pl</p></body></html>")
        if u.path != DIR + "/nowosci.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        cb = params.get("str", "")
        if MODE != "vuln":
            cb = html.escape(cb)
        self._send(200, "<html><body><h2>News</h2><p>%s</p></body></html>" % cb)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
