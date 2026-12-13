#!/usr/bin/env python3
"""Simply Classified 0.2 mock — adverts.php 'category_id' SQL injection.

adverts.php builds a 10-column advert SELECT from the raw `category_id` GET value and prints
column 3 as the advert title. The SQL engine is emulated: only
  <id> UNION ALL SELECT 1,2,<expr>,4,5,6,7,8,9,10
with <expr> = CONCAT(0x<hex>,<a>*<b>,0x<hex>) (or a plain literal) is evaluated.

Modes (SC_MODE): vuln | patched (category_id cast to an integer) | reflect (honeypot that
echoes the raw query string without evaluating it). SC_DIR = install directory.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("SC_MODE", "patched")
BASE = os.environ.get("SC_DIR", "").rstrip("/")

UNION_RE = re.compile(
    r"^\d+\s+union\s+all\s+select\s+1,2,"
    r"concat\(0x([0-9a-f]+),(\d+)\*(\d+),0x([0-9a-f]+)\),4,5,6,7,8,9,10\s*$", re.I)


def xml(name):
    return "<html><head><title>Simply Classified</title></head><body><h1>%s</h1></body></html>" % name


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
        if sp.path != BASE + "/adverts.php":
            self._send(404, "Not found", "text/plain")
            return
        q = unquote(sp.query)
        r = q[len("category_id="):] if q.startswith("category_id=") else ""
        if MODE == "reflect":
            self._send(200, xml(q))
            return
        if MODE == "patched":
            self._send(200, xml("") if not r.strip().isdigit() else xml("Used Bike"))
            return
        m = UNION_RE.match(r)
        if m:
            h1, a, b, h2 = m.groups()
            self._send(200, xml(bytes.fromhex(h1).decode() + str(int(a) * int(b)) + bytes.fromhex(h2).decode()))
        else:
            self._send(200, xml("Used Bike" if r.strip().isdigit() else ""))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
