#!/usr/bin/env python3
"""Mako Server examples application mock (CVE-2025-34095).

MAKO_MODE:
  vuln     PUT /examples/save.lsp?ex=<n> stores the body (204, Server: MakoServer.net); GET
           /examples/manage.lsp?execute=true&ex=<n>&type=lua runs it: os.execute('wget ... <url> ...') makes the mock
           fetch <url> (the callback).
  patched  save.lsp answers 403.
  nosrv    stores and runs files but the Server header is not MakoServer.net (the feed must stay silent).
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MAKO_MODE", "patched")
FILES = {}


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            r.read(1024)
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Server", "Apache" if MODE == "nosrv" else "MakoServer.net")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        parts = urlsplit(self.path)
        n = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(n).decode("utf-8", "replace")
        if parts.path != "/examples/save.lsp" or MODE == "patched":
            self._send(403, b"Forbidden")
            return
        FILES[parse_qs(parts.query).get("ex", [""])[0]] = data
        self._send(204)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query)
        if parts.path == "/examples/manage.lsp" and MODE != "patched" and q.get("execute") == ["true"]:
            code = FILES.get(q.get("ex", [""])[0], "")
            m = re.match(r"os\.execute\('wget -q -O /dev/null (\S+) \|\| curl", code)
            if m:
                fetch(m.group(1))
            self._send(200, b"ok")
            return
        self._send(404, b"Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
