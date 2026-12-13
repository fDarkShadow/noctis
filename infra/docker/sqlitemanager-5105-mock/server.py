#!/usr/bin/env python3
"""SQLiteManager main.php dbsel parameter XSS mock (CVE-2012-5105).

SQLM_MODE:
  vuln     <dir>/main.php?dbsel=X prints X raw in an inline script of the page
  patched  X is HTML-encoded
  echo     catch-all: every path prints dbsel raw
SQLM_DIR: install folder, default "/sqlitemanager"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SQLM_MODE", "patched")
DIR = os.environ.get("SQLM_DIR", "/sqlitemanager")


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
        if MODE != "echo" and parts.path != DIR + "/main.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        db = parse_qs(parts.query).get("dbsel", [""])[0]
        if MODE == "patched":
            db = html.escape(db)
        self._send(200, "<html><head><title>SQLiteManager</title><script>var dbsel='%s';</script></head>"
                   "<body>SQLiteManager</body></html>" % db)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
