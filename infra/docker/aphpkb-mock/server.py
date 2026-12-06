#!/usr/bin/env python3
"""Andy's PHP Knowledgebase mock — CVE-2011-1546 (a_viewusers.php s SQL injection).

Emulates a_viewusers.php, which runs
    SELECT <7 columns> FROM authors AS au LIMIT <s>, 5
and prints one table row per result, first column = author name. In vuln mode s is
unfiltered: "1 UNION SELECT e1,...,e7 limit 0" (e = integer, integer+integer or null,
as MySQL evaluates it) adds a row printed in the table.

APHPKB_MODE:
  vuln     0.95.2 — unfiltered s (QoD 97).
  patched  0.95.3 — s must be numeric, else 0; injection text ignored.
  echo     not vulnerable: echoes the query string unescaped, never computes it.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("APHPKB_MODE", "patched")
DIRS = ("", "/aphpkb", "/kb", "/knowledgebase")


def page(inner):
    return ("<html><body><div class=\"navstrip\">aphpkb &raquo; <a href=\"index.php\">Knowledgebase</a> "
            "&raquo; <font color=\"red\">View Registered Users</font></div>%s</body></html>" % inner).encode()


def evaluate(expr):
    expr = expr.strip()
    if expr.lower() == "null":
        return ""
    m = re.fullmatch(r"(\d+)\s*(?:\+\s*(\d+))?", expr)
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
        if not any(u.path == d + "/a_viewusers.php" for d in DIRS):
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, page("<p>%s</p>" % unquote(u.query)))
        raw = unquote(u.query.split("s=", 1)[1].split("&")[0].replace("+", " ")) if "s=" in u.query else "0"
        rows = "<tr><td><a href=\"a_authordetails.php?aid=1\">Admin, Site</a></td><td>0</td></tr>"
        if MODE == "vuln":
            m = re.fullmatch(r"\s*\d+\s+UNION\s+SELECT\s+(.+?)\s+limit\s+0\s*", raw, re.I)
            if m:
                cols = m.group(1).split(",")
                if len(cols) != 7:
                    return self._send(200, "The used SELECT statements have a different number of columns")
                try:
                    vals = [evaluate(c) for c in cols]
                except ValueError:
                    return self._send(200, "Unknown column")
                rows += "<tr><td><a href=\"a_authordetails.php?aid=%s\">%s</a></td><td>%s</td></tr>" % (vals[1], vals[0], vals[2])
        return self._send(200, page("<table>%s</table>" % rows))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
