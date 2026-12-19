#!/usr/bin/env python3
"""Quicksilver Forums detection mock (no CVE).

QSD_MODE
  vuln     /forum/index.php carries the footer credit; docs/CHANGES.txt lists the version
  ctx      /board/index.php carries the credit (lower-case markup), no changelog
  patched  nothing served (404)
  echo     every path returns the credit page (the absent-page control must suppress it)
  partial  /forum/index.php: 200 page without the credit (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("QSD_MODE", "patched")
FRONT = ('<html><body><div id="footer">Powered by <a href="http://www.quicksilverforums.com">'
         "Quicksilver Forums</a> &copy; 2005</div></body></html>")
NOTES = "Changes for 1.4.2\n- fixes\n\nChanges for 1.4.1 (older)\n- fixes\n"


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, FRONT)
        if MODE == "vuln" and path == "/forum/index.php":
            return self._send(200, FRONT)
        if MODE == "vuln" and path == "/forum/docs/CHANGES.txt":
            return self._send(200, NOTES)
        if MODE == "ctx" and path == "/board/index.php":
            return self._send(200, FRONT.replace("Powered by", "powered by"))
        if MODE == "partial" and path == "/forum/index.php":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
