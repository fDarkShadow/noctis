#!/usr/bin/env python3
"""phpWebSite FCKeditor custom.php "local" reflection mock.

PHPWS_MODE
  vuln     custom.php writes local unescaped; other paths 404
  patched  local is escaped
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
        local = parse_qs(u.query).get("local", [""])[0]
        if MODE == "echo":
            return self._send(200, "<html><body>" + local + "</body></html>")
        if u.path == DIR + "/javascript/editors/fckeditor/editor/custom.php":
            shown = local if MODE == "vuln" else html.escape(local)
            return self._send(200, "<html><body>" + shown + "</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
