#!/usr/bin/env python3
"""Comparison Engine Power mock — product.comparision.php 'cat' SQL injection.

product.comparision.php builds a 5-column product SELECT from the raw `cat` GET value and prints
column 2 as the product name. The SQL engine is emulated: only
  null UNION ALL SELECT 1,<expr>,3,4,5-- -
with <expr> = CONCAT(0x<hex>,<a>*<b>,0x<hex>) (or a plain literal) is evaluated.

Modes (CE_MODE): vuln | patched (cat cast to an integer) | reflect (honeypot that
echoes the raw query string without evaluating it). CE_DIR = install directory.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("CE_MODE", "patched")
BASE = os.environ.get("CE_DIR", "").rstrip("/")

UNION_RE = re.compile(
    r"^[^,]*?\s+union\s+all\s+select\s+1,"
    r"concat\(0x([0-9a-f]+),(\d+)\*(\d+),0x([0-9a-f]+)\),3,4,5--\s*-?\s*$", re.I)


def xml(name):
    return "<html><head><title>Comparison Engine Power</title></head><body><h1>%s</h1></body></html>" % name


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        sp = urlsplit(self.path)
        if sp.path != BASE + "/product.comparision.php":
            self._send(404, "Not found", "text/plain")
            return
        q = unquote(sp.query)
        r = parse_qs(sp.query).get("cat", [""])[0]
        if MODE == "reflect":
            self._send(200, xml(q))
            return
        if MODE == "patched":
            self._send(200, xml("") if not r.strip().isdigit() else xml("GSM Phone"))
            return
        m = UNION_RE.match(r)
        if m:
            h1, a, b, h2 = m.groups()
            self._send(200, xml(bytes.fromhex(h1).decode() + str(int(a) * int(b)) + bytes.fromhex(h2).decode()))
        else:
            self._send(200, xml("GSM Phone" if r.strip().isdigit() else ""))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
