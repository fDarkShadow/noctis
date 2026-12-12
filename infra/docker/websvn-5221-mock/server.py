#!/usr/bin/env python3
"""WebSVN diff.php path XSS mock (CVE-2011-5221).

WEBSVN5221_MODE:
  vuln     /websvn/diff.php prints the path parameter unencoded
  patched  path is HTML-encoded
  echo     honeypot: /websvn/ pages print every query value unencoded (the witness must suppress it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBSVN5221_MODE", "patched")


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
        if parts.path == "/websvn/":
            self._send(200, '<html><body><a href="listing.php?repname=myrepo">myrepo</a></body></html>')
            return
        if parts.path != "/websvn/diff.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if params.get("repname") != "myrepo":
            self._send(200, "<html><body>No such repository</body></html>")
            return
        v = params.get("path", "")
        if MODE != "vuln":
            v = html.escape(v)
        self._send(200, "<html><body><h2>Diff of %s</h2></body></html>" % v)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
