#!/usr/bin/env python3
"""phpWebSite mod.php?mod=userpage "page_id" reflection mock.

PHPWS_MODE
  vuln     mod.php with mod=userpage writes page_id unescaped; other paths 404
  patched  page_id is escaped
  echo     every path writes the query string unescaped (the absent-script control must catch it)
PHPWS_DIR  install directory (default /phpwebsite)
"""
import os, html
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHPWS_MODE", "patched")
DIR = os.environ.get("PHPWS_DIR", "/phpwebsite")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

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
        q = parse_qs(u.query)
        pid = q.get("page_id", [""])[0]
        if MODE == "echo":
            return self._send(200, "<html><body>" + pid + "</body></html>")
        if u.path == DIR + "/mod.php" and q.get("mod", [""])[0] == "userpage":
            shown = pid if MODE == "vuln" else html.escape(pid)
            return self._send(200, "<html><body>Page " + shown + "</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
