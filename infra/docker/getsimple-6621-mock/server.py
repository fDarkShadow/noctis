#!/usr/bin/env python3
"""GetSimple CMS admin/index.php success parameter XSS mock (CVE-2012-6621).

GS6621_MODE:
  vuln     <dir>/admin/index.php prints the success parameter unencoded
  patched  success is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (the witness must suppress it)
GS6621_DIR: GetSimple folder, default ""; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("GS6621_MODE", "patched")
DIR = os.environ.get("GS6621_DIR", "")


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
        if parts.path != DIR + "/admin/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        action = params.get("success", "")
        if MODE != "vuln":
            action = html.escape(action)
        self._send(200, "<html><body><div>page</div><p>GetSimple login</p>%s</body></html>" % action)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
