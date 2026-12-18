#!/usr/bin/env python3
"""Sambar mock — /search/results.stm?indexname=<value>.

SBS_MODE:
  vuln     indexname is printed raw into the result page
  patched  indexname is HTML-escaped
  always   every request returns a page mirroring the raw request line (echo/honeypot, must stay clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("SBS_MODE", "patched")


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
        if MODE == "always":
            return self._send(200, "<html><body>%s</body></html>" % self.path)
        u = urlsplit(self.path)
        if u.path == "/search/results.stm":
            v = ""
            for kv in u.query.split("&"):
                if kv.startswith("indexname="):
                    v = unquote(kv[10:])
            if MODE != "vuln":
                v = html.escape(v)
            return self._send(200, "<html><body><FONT>S</FONT>AMBAR<br>>S</FONT>AMBAR<input name=indexname value=%s></body></html>" % v)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
