#!/usr/bin/env python3
"""Mock for the Galilery index.php directory parameter traversal.

GALILERY_MODE
  vuln    : /galilery/index.php lists the directory named by d (../ resolved).
  patched : d is ignored; the gallery page is always served.
  blanket : the root listing for every request.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("GALILERY_MODE", "patched")
DIRS = {"/": ["bin", "boot", "dev", "etc", "home", "proc", "root", "sbin", "usr", "var"]}
PAGE = '<html><body><a href="http://galilery.sourceforge.net/">Maximo Galilery</a></body></html>'


def listing(names):
    return PAGE + "".join('<a href="?d=%s">%s</a>' % (n, n) for n in names)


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
        path, _, query = self.path.partition("?")
        if MODE == "blanket":
            self._send(200, listing(DIRS["/"]))
            return
        if path != "/galilery/index.php":
            self._send(404, "not found")
            return
        d = parse_qs(query).get("d", [None])[0]
        if MODE == "vuln" and d:
            target = posixpath.normpath("/var/www/galilery/pics/" + d)
            if target in DIRS:
                self._send(200, listing(DIRS[target]))
                return
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
