#!/usr/bin/env python3
"""CGIEmail cgicso query XSS mock (no CVE).

CGC_MODE
  vuln      /cgicso (also under /cgi-bin) reflects query unescaped; other pages do not
  patched   the value is HTML-escaped
  catchall  every request reflects the query value unescaped (the absent-page control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CGC_MODE", "patched")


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
        name = parse_qs(u.query).get("query", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html>" + name + "</html>")
        if u.path in ("/cgicso", "/cgi-bin/cgicso"):
            shown = name if MODE == "vuln" else html.escape(name)
            return self._send(200, "<html>" + shown + "</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
