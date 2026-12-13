#!/usr/bin/env python3
"""WordPress Rokbox (TimThumb 1.16) thumb.php src reflected XSS mock (no CVE).

RK_MODE
  vuln      /wp-content/plugins/wp_rokbox/thumb.php?src=<x> prints <x> unescaped in the error page
  patched   the src value is HTML-escaped
  catchall  every path echoes the whole request path unescaped (the other-script control must keep it clean)
"""
import html
import os
from urllib.parse import urlsplit, parse_qs, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("RK_MODE", "patched")
PATH = "/wp-content/plugins/wp_rokbox/thumb.php"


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
        if MODE == "catchall":
            self._send(200, "<html>imThumb version 1.16 <p>%s</p></html>" % unquote(self.path))
        elif u.path == PATH:
            src = parse_qs(u.query).get("src", [""])[0]
            src = src if MODE == "vuln" else html.escape(src)
            self._send(200, "<html><body><h1>A TimThumb error has occured</h1><p>The following error(s) occured:<br />%s</p><p>Query String : src=%s</p><p>imThumb version 1.16</p></body></html>" % (src, src))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
