#!/usr/bin/env python3
"""Bigforum mock — CVE-2010-0948 (profil.php?id= SQL injection, magic_quotes off).

Emulates profil.php, which runs
    SELECT <29 columns> FROM users WHERE id = '<id>'
and prints the first row as a profile table. In vuln mode `id` is unfiltered:
"-1' union select e1,...,e29 -- " (e = integer or integer+integer, as MySQL
evaluates it) adds a row that is printed in place of the missing member. A
wrong column count prints MySQL's "different number of columns" error.

BIGFORUM_MODE:
  vuln     Bigforum 4.5 — unfiltered id (QoD 97).
  patched  id escaped/cast — injection text ignored.
  static   not vulnerable: always prints a profile whatever id is — must stay clean.
  echo     not vulnerable: echoes the query string unescaped, never computes it
           — must stay clean.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("BIGFORUM_MODE", "patched")
DIRS = ("", "/bigforum", "/bf")
FOOT = "<p>Powered by Bigforum</p>"


def page(inner):
    return ("<html><body>%s%s</body></html>" % (inner, FOOT)).encode()


def profile(values):
    rows = "".join("<tr><td>Field%d :</td><td>%s</td></tr>" % (i, v) for i, v in enumerate(values))
    return "<table>%s</table>" % rows


def evaluate(expr):
    m = re.fullmatch(r"\s*(\d+)\s*(?:\+\s*(\d+)\s*)?", expr)
    if not m:
        raise ValueError
    return str(int(m.group(1)) + int(m.group(2) or 0))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        path = u.path
        if not any(path in (d + "/index.php", d + "/profil.php") for d in DIRS):
            return self._send(404, "Not found")
        if path.endswith("/index.php"):
            return self._send(200, page("<h1>Bigforum</h1>"))
        raw = unquote(u.query.split("id=", 1)[1].split("&")[0].replace("+", " ")) if "id=" in u.query else "0"
        if MODE == "echo":
            return self._send(200, page("<p>%s</p>" % unquote(u.query)))
        if MODE == "static":
            return self._send(200, page(profile(["1", "demo"] + ["x"] * 27)))
        if MODE == "patched":
            return self._send(200, page("<p>No such member</p>"))
        m = re.fullmatch(r"-?\d+'\s+union\s+select\s+(.+?)\s*--\s*", raw, re.I)
        if not m:
            return self._send(200, page("<p>No such member</p>"))
        cols = m.group(1).split(",")
        if len(cols) != 29:
            return self._send(200, page("<p>The used SELECT statements have a different number of columns</p>"))
        try:
            values = [evaluate(c) for c in cols]
        except ValueError:
            return self._send(200, page("<p>You have an error in your SQL syntax</p>"))
        self._send(200, page(profile(values)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
