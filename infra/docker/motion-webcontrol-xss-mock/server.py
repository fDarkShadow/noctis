#!/usr/bin/env python3
"""Motion web control config/set process_id_file reflected XSS mock (no CVE).

MO_MODE
  vuln      /0/config/set?process_id_file=<x> prints <x> unescaped
  patched   the value is HTML-escaped
  catchall  every path echoes the whole request path unescaped (the control on another camera must keep it clean)
The mock also listens on port 80/443 like the other mocks; the feed runs against whichever port is matched.
"""
import html
import os
from urllib.parse import urlsplit, parse_qs, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MO_MODE", "patched")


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
            self._send(200, "<html><body><h3>>Motion</h3><a>>All<</a><ul><li>>process_id_file</li>%s</ul></body></html>" % unquote(self.path))
        elif u.path == "/":
            self._send(200, "<html><body><h3>>Motion</h3><a>>All<</a></body></html>")
        elif u.path == "/0/config/set":
            val = parse_qs(u.query).get("process_id_file", [""])[0]
            val = val if MODE == "vuln" else html.escape(val)
            self._send(200, "<html><body><ul><li>>process_id_file</li><li>%s</li></ul></body></html>" % val)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
