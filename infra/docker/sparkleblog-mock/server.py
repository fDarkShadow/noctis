#!/usr/bin/env python3
"""SparkleBlog journal.php mock — unsanitised id parameter echoed in the SQL error.

SPARKLE_MODE
  vuln     journal.php?id=' prints the failing query "SELECT * FROM php_blog WHERE id='''"
  patched  the id parameter is cast to a number, no query is printed
  always   the query text is printed on every request (the control must keep it clean)
SPARKLE_DIR (default "") is the directory the blog is served under.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("SPARKLE_MODE", "patched")
BASE = os.environ.get("SPARKLE_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != BASE + "/journal.php":
            self._send(404, "Not found")
            return
        ident = parse_qs(u.query).get("id", [""])[0]
        if MODE == "always" or (MODE == "vuln" and "'" in ident):
            self._send(200, "<html>Error: SELECT * FROM php_blog WHERE id=%s</html>" % ident)
        else:
            self._send(200, "<html><title>SparkleBlog</title>Entry %s</html>" % (ident if ident.isdigit() else "0"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
