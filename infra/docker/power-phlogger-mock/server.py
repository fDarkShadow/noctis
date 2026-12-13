#!/usr/bin/env python3
"""PowerPhlogger 2.2.5 mock — index.php landing page and dspStats.php.

CVE-2009-4253: dspStats.php prints the edit parameter without encoding.
PHLOGGER_MODE: vuln (raw echo) | patched (htmlspecialchars) | catchall (every page echoes
the decoded query raw, product title included: must give no finding).
PHLOGGER_DIR: install directory prefix (default "/pphlogger"; "" = web root).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PHLOGGER_MODE", "patched")
DIR = os.environ.get("PHLOGGER_DIR", "/pphlogger")

INDEX = "<html><head><title>PowerPhlogger</title></head><body><h1>PowerPhlogger</h1><form action=\"index.php\" method=\"post\"></form></body></html>"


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
        edit = parse_qs(u.query).get("edit", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html><head><title>PowerPhlogger</title></head><body>%s</body></html>" % unquote(u.query))
        if u.path == DIR + "/index.php":
            return self._send(200, INDEX)
        if u.path == DIR + "/dspStats.php":
            val = edit if MODE == "vuln" else html.escape(edit)
            return self._send(200, "<html><body><h2>Statistics: %s</h2></body></html>" % val)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
