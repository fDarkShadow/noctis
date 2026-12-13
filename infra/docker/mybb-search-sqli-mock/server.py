#!/usr/bin/env python3
"""MyBB search.php keywords SQL injection mock (no CVE).

MYBBS_MODE:
  vuln     POST <dir>/search.php with a quote in keywords answers a MySQL syntax error quoting the end of the keywords
  patched  the keywords are escaped, the search page answers normally
  echo     catch-all: every POST (any path, any keywords) answers the SQL error; the index is served at <dir>/index.php
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MYBBS_MODE", "patched")
NOT_FOUND = "<html><body><h1>Not Found</h1></body></html>"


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
            self._send(200, "<html><head><title>Forum</title></head><body>Powered By MyBB</body></html>")
        else:
            self._send(404, NOT_FOUND)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        kw = form.get("keywords", [""])[0]
        if MODE == "echo":
            err = True
        elif self.path.split("?")[0] != "/search.php":
            self._send(404, NOT_FOUND)
            return
        else:
            err = MODE == "vuln" and "'" in kw
        if err:
            tail = kw[-18:]
            self._send(200, "<html><body>MyBB SQL Error<br>You have an error in your SQL syntax; check the manual "
                       "that corresponds to your MySQL server version for the right syntax to use near '%s' at line 1</body></html>" % tail)
        else:
            self._send(200, "<html><body>Search results: none</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
