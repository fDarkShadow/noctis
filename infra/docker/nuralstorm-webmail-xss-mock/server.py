#!/usr/bin/env python3
"""NuralStorm Webmail 0.985b book_include.php BGCOLOR1 reflected XSS mock (no CVE).

NURAL_MODE
  vuln      BGCOLOR1 is printed raw inside a bgcolor attribute of the address-book page
  patched   BGCOLOR1 is HTML-encoded
  echo      catch-all: every path prints the query values raw and carries the page marker
NURAL_DIR   install folder, default "" (web root); other paths answer 404 (echo answers everywhere)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("NURAL_MODE", "patched")
DIR = os.environ.get("NURAL_DIR", "").rstrip("/")


def page(color):
    return ('<html><body bgcolor="%s"><form name="f"><select name="addr"></select>'
            '<script>function pick(){ document.f.addr.selectedIndex = 0; }</script></form></body></html>' % color)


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
        color = parse_qs(u.query, keep_blank_values=True).get("BGCOLOR1", [""])[0]
        if MODE == "echo":
            return self._send(200, page(color))
        if u.path == DIR + "/book_include.php":
            return self._send(200, page(color if MODE == "vuln" else html.escape(color, quote=True)))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
