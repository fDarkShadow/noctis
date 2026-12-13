#!/usr/bin/env python3
"""Ultimate PHP Board search.php q parameter XSS mock (CVE-2015-2217).

UPB2217_MODE:
  vuln     <dir>/ shows the UPB footer; <dir>/search.php prints q unencoded
  patched  q is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no UPB footer)
UPB2217_DIR: board folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("UPB2217_MODE", "patched")
DIR = os.environ.get("UPB2217_DIR", "")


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
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path in (DIR, DIR + "/", DIR + "/index.php"):
            self._send(200, "<html><body><h1>Forum</h1><p>Powered by UPB v2.2.7</p></body></html>")
            return
        if parts.path == DIR + "/search.php":
            q = params.get("q", "")
            if MODE != "vuln":
                q = html.escape(q)
            self._send(200, "<html><body><form><input name=\"q\" value='%s'></form>"
                            "<p>Powered by UPB v2.2.7</p></body></html>" % q)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
