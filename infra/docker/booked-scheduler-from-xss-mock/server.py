#!/usr/bin/env python3
"""Booked Scheduler index.php from-parameter XSS mock (no CVE).

BFX_MODE
  vuln      index.php reflects "from" unescaped in a Booked Scheduler page
  patched   index.php HTML-escapes "from"
  catchall  every path reflects "from" unescaped in a page that does not name Booked (the product check must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BFX_MODE", "patched")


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
        frm = parse_qs(u.query).get("from", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html><body>echo: " + frm + "</body></html>")
        if u.path == "/index.php":
            shown = frm if MODE == "vuln" else html.escape(frm)
            return self._send(200, '<html><title>Booked Scheduler</title><input value="' + shown + '"></html>')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
