#!/usr/bin/env python3
"""Joostina com_search ordering XSS mock (no CVE).

JSA_MODE
  vuln      /joostina|/cms|"" index.php reflects ordering unescaped inside an attribute; other pages do not reflect it
  patched   ordering is HTML-escaped
  catchall  every request reflects ordering unescaped (the absent-page control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("JSA_MODE", "patched")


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

    def _page(self, order):
        return "<html><title>Joostina CMS</title><form><input name=ordering value=\"" + order + "\"></form></html>"

    def do_GET(self):
        u = urlsplit(self.path)
        order = parse_qs(u.query).get("ordering", [""])[0]
        if MODE == "catchall":
            return self._send(200, self._page(order))
        if u.path in ("/joostina/index.php", "/cms/index.php", "/index.php"):
            shown = order if MODE == "vuln" else html.escape(order)
            return self._send(200, self._page(shown))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
