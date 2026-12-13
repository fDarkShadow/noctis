#!/usr/bin/env python3
"""Brewthology 0.1 mock — beerxml.php 'r' SQL injection.

beerxml.php builds an 11-column recipe SELECT from the raw `r` GET value and prints
column 6 in the BeerXML <NAME> element. The SQL engine is emulated: only
  <id> UNION SELECT 1,2,3,4,5,<expr>,7,8,9,10,11
with <expr> = CONCAT(0x<hex>,<a>*<b>,0x<hex>) (or a plain literal) is evaluated.

Modes (BREW_MODE): vuln | patched (r cast to an integer) | reflect (honeypot that
echoes the raw query string without evaluating it). BREW_DIR = install directory.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("BREW_MODE", "patched")
BASE = os.environ.get("BREW_DIR", "").rstrip("/")

UNION_RE = re.compile(
    r"^[^,]*?\s+union\s+select\s+1,2,3,4,5,"
    r"concat\(0x([0-9a-f]+),(\d+)\*(\d+),0x([0-9a-f]+)\),7,8,9,10,11\s*$", re.I)


def xml(name):
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<RECIPES><RECIPE><VERSION>1</VERSION>'
            '<NAME>%s</NAME></RECIPE></RECIPES>' % name)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/xml"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        sp = urlsplit(self.path)
        if sp.path != BASE + "/beerxml.php":
            self._send(404, "Not found", "text/plain")
            return
        q = unquote(sp.query)
        r = q[2:] if q.startswith("r=") else ""
        if MODE == "reflect":
            self._send(200, xml(q))
            return
        if MODE == "patched":
            self._send(200, xml("") if not r.strip().isdigit() else xml("Pale Ale"))
            return
        m = UNION_RE.match(r)
        if m:
            h1, a, b, h2 = m.groups()
            self._send(200, xml(bytes.fromhex(h1).decode() + str(int(a) * int(b)) + bytes.fromhex(h2).decode()))
        else:
            self._send(200, xml("Pale Ale" if r.strip().isdigit() else ""))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
