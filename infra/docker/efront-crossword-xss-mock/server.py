#!/usr/bin/env python3
"""eFront crossword submitScore.php seq reflection mock.

EFRONT_MODE
  vuln     submitScore.php writes seq unescaped (after "Score:"); other paths 404
  patched  seq is escaped
  echo     every path writes the query string unescaped (the absent-page control must catch it)
"""
import os, html
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EFRONT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlparse(self.path)
        seq = parse_qs(u.query).get("seq", [""])[0]
        if MODE == "echo":
            return self._send(200, "<html><body>Score:" + seq + "</body></html>")
        if u.path.endswith("/modules/module_crossword/app/submitScore.php"):
            shown = seq if MODE == "vuln" else html.escape(seq)
            return self._send(200, "<html><body>Score:" + shown + "</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
