#!/usr/bin/env python3
"""WebSVN log.php path XSS mock (CVE-2016-1236, CVE-2016-2511).

WEBSVN1236_MODE:
  vuln     <dir>/log.php prints path unencoded in a WebSVN page
  patched  path is HTML-encoded
  echo     honeypot: every path prints every query value unencoded, with a WebSVN mention
WEBSVN1236_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBSVN1236_MODE", "patched")
DIR = os.environ.get("WEBSVN1236_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body><h1>WebSVN</h1>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/log.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("path", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, "<html><head><title>WebSVN - Log</title></head><body><h1>WebSVN</h1><div>Log for path %s</div></body></html>" % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
