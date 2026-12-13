#!/usr/bin/env python3
"""FreznoShop mock — product_details.php 'id' SQL injection.

product_details.php builds a 12-column product SELECT from the raw `id` GET value and prints
column 3 as the product name. The SQL engine is emulated: only
  -<n> UNION SELECT 1,2,<expr>,4,5,6,7,8,9,10,11,12-- -
with <expr> = CONCAT(0x<hex>,<a>*<b>,0x<hex>) (or a plain literal) is evaluated.

Modes (FZ_MODE): vuln | patched (id cast to an integer) | reflect (honeypot that
echoes the raw query string without evaluating it). FZ_DIR = install directory.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("FZ_MODE", "patched")
BASE = os.environ.get("FZ_DIR", "").rstrip("/")

UNION_RE = re.compile(
    r"^-?\d+\s+union\s+select\s+1,2,"
    r"concat\(0x([0-9a-f]+),(\d+)\*(\d+),0x([0-9a-f]+)\),4,5,6,7,8,9,10,11,12--\s*-?\s*$", re.I)


def xml(name):
    return "<html><head><title>FreznoShop</title></head><body><h1>%s</h1></body></html>" % name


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
        if sp.path != BASE + "/product_details.php":
            self._send(404, "Not found", "text/plain")
            return
        q = unquote(sp.query)
        r = q[len("id="):] if q.startswith("id=") else ""
        if MODE == "reflect":
            self._send(200, xml(q))
            return
        if MODE == "patched":
            self._send(200, xml("") if not r.strip().isdigit() else xml("Red Shoes"))
            return
        m = UNION_RE.match(r)
        if m:
            h1, a, b, h2 = m.groups()
            self._send(200, xml(bytes.fromhex(h1).decode() + str(int(a) * int(b)) + bytes.fromhex(h2).decode()))
        else:
            self._send(200, xml("Red Shoes" if r.strip().isdigit() else ""))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
