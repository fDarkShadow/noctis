#!/usr/bin/env python3
"""Sahana Agasti www/stream.php "mod" local file inclusion mock.

stream.php includes mod/<mod>/... built from the unchecked mod parameter; "../" sequences and a trailing
NUL byte (%00, PHP < 5.3.4) reach any readable file, which is printed as-is.

SAHANA_MODE:
  vuln      traversal to an existing file prints that file
  patched   mod is validated: every traversal gets a generic error page
  honeypot  prints a fake /etc/passwd for any mod that ENDS in etc/passwd (the feed's control path
            keeps the same ending through an absent directory and must keep it clean)
SAHANA_DIR: URL folder holding www/, default "/sahana"; other paths answer 404.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit, parse_qsl

from mocklib import serve

MODE = os.environ.get("SAHANA_MODE", "patched")
DIR = os.environ.get("SAHANA_DIR", "/sahana")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
FILES = {"/etc/passwd": PASSWD}
APPROOT = "/usr/share/sahana/www/"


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
        if parts.path != DIR + "/www/stream.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        mod = unquote(dict(parse_qsl(parts.query, keep_blank_values=True)).get("mod", ""), errors="replace")
        if MODE == "patched" or "\x00" not in mod:
            return self._send(200, "<html><body>Invalid module</body></html>")
        raw = mod.split("\x00")[0]
        if MODE == "honeypot":
            if raw.endswith("etc/passwd"):
                return self._send(200, PASSWD)
            return self._send(200, "<html><body>Invalid module</body></html>")
        target = posixpath.normpath(APPROOT + "mod/" + raw)
        if target in FILES:
            return self._send(200, FILES[target])
        return self._send(200, "<html><body>Invalid module</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
