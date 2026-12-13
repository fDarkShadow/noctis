#!/usr/bin/env python3
"""Exposed Subversion .svn/entries mock (no CVE).

GET <dir>/.svn/entries   (dir: "", /svn, /cgi-bin)

SVNENT_MODE
  vuln     .svn/entries returns the working-copy metadata
  patched  .svn is denied (403)
  echo     honeypot: every path returns the metadata text
  partial  200 HTML page without any entries marker (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SVNENT_MODE", "patched")
ENTRIES = (
    '10\n\ndir\n1234\nhttp://svn.example.test/repo/trunk\nhttp://svn.example.test/repo\n\n'
    '2013-01-01T00:00:00.000000Z\n\nindex.php\nfile\n\n\nhas-props\ncommitted-rev="1200"\n'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, ENTRIES)
        for b in ("/svn", "/cgi-bin"):
            if path.startswith(b + "/"):
                path = path[len(b):]
        if path != "/.svn/entries":
            return self._send(404, "Not found", "text/html")
        if MODE == "vuln":
            return self._send(200, ENTRIES)
        if MODE == "partial":
            return self._send(200, "<html><body>Welcome</body></html>", "text/html")
        self._send(403, "Forbidden", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
