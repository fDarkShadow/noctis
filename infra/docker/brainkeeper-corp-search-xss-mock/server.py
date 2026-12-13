#!/usr/bin/env python3
"""BrainKeeper Enterprise Wiki corp/search.php XSS mock.

BRAINKEEPER_MODE:
  vuln     POST /corp/search.php CorpSearchQuery=<value> echoes the value unencoded
  patched  the value is HTML-encoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("BRAINKEEPER_MODE", "patched")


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
        if self.path.split("?")[0] == "/index.php":
            return self._send(200, "<html><title>BrainKeeper Enterprise Wiki</title><p>(c) BrainKeeper, Inc</p></html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if self.path.split("?")[0] != "/corp/search.php":
            return self._send(404, "Not found")
        val = form.get("CorpSearchQuery", [""])[0]
        if MODE != "vuln":
            val = html.escape(val)
        self._send(200, "<html><body>Results for: %s</body></html>" % val)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
