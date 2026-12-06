#!/usr/bin/env python3
"""AstroSPACES mock — CVE-2008-4642 (profile.php?action=view&id= SQL injection).

Emulates profile.php, which runs
    SELECT <14 columns> FROM users WHERE id = <id>
and prints the first column set as a profile table. In vuln mode `id` is
unfiltered: "0 UNION SELECT e1,...,e14" (e = integer or integer+integer, as
MySQL evaluates it) adds a row that is printed in place of the missing member.
A wrong column count prints MySQL's "different number of columns" error.

ASTRO_MODE:
  vuln     AstroSPACES 1.1.1 — unfiltered id (QoD 97).
  patched  id cast to int — injection text ignored.
  static   not vulnerable: always prints a profile with "Username :" whatever id
           is (the NASL's label check would flag it) — must stay clean.
  echo     not vulnerable: echoes the query string unescaped, never computes it
           — must stay clean.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("ASTRO_MODE", "patched")
DIRS = ("", "/astrospaces")
FOOT = "<p>Powered By AstroSPACES</p>"


def page(inner):
    return ("<html><body>%s%s</body></html>" % (inner, FOOT)).encode()


def profile(values):
    rows = "".join("<tr><td>Field%d :</td><td>%s</td></tr>" % (i, v) for i, v in enumerate(values))
    return "<table><tr><td>Username :</td><td>%s</td></tr>%s</table>" % (values[1], rows)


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
        base = next((d for d in DIRS if path in (d + "/index.php", d + "/profile.php")), None)
        if base is None:
            return self._send(404, "Not found")
        if path.endswith("/index.php"):
            return self._send(200, page("<h1>AstroSPACES</h1>"))
        q = parse_qs(u.query, keep_blank_values=True)
        raw = unquote(u.query.split("id=", 1)[1].split("&")[0].replace("+", " ")) if "id=" in u.query else "0"
        if MODE == "echo":
            return self._send(200, page("<p>%s</p>" % unquote(u.query)))
        if MODE == "static":
            return self._send(200, page(profile(["1", "demo"] + ["x"] * 12)))
        if q.get("action", [""])[0] != "view":
            return self._send(200, page("<p>Welcome</p>"))
        if MODE == "patched":
            return self._send(200, page("<p>No such member</p>"))
        m = re.fullmatch(r"\s*\d+\s+UNION\s+SELECT\s+(.+?)\s*(?:--.*)?", raw, re.I)
        if not m:
            return self._send(200, page("<p>No such member</p>"))
        cols = [c for c in m.group(1).split(",")]
        if len(cols) != 14:
            return self._send(200, page("<p>The used SELECT statements have a different number of columns</p>"))
        try:
            values = [evaluate(c) for c in cols]
        except ValueError:
            return self._send(200, page("<p>You have an error in your SQL syntax</p>"))
        self._send(200, page(profile(values)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
