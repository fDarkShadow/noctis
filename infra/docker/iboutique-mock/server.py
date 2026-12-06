#!/usr/bin/env python3
"""NetArt Media iBoutique 4.0 mock — CVE-2012-4039 (`key`) and CVE-2010-5020 (`page`).

Emulates /index.php (front page, "Why iBoutique?") and
/index.php?mod=products&key=<key>, which puts `key` unescaped into a quoted
LIKE '%<key>%' query and prints the MySQL error.
Same behaviour as a real MySQL/MariaDB sink:
  - an odd number of quotes in `key` leaves the query unbalanced -> syntax error;
  - RLIKE IF(a+b=s,1,0x28) fails ("(" regex) whenever a+b != s, rows or not.

IBOUTIQUE_MODE:
  vuln          errors displayed.
  vuln_norlike  errors displayed, a filter drops RLIKE requests (generic page)
                -> quote + control branch (QoD 75).
  alwayserr     the page prints a SQL error whatever `key` holds -> must stay clean.
  patched       `key` escaped, never an error.
Served under /iboutique and at the root.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("IBOUTIQUE_MODE", "patched")
RLIKE_RE = re.compile(r"RLIKE IF\((\d+)\+(\d+)=(\d+),1,0x28\)", re.I)

HOME = ("<html><head><title>iBoutique</title></head><body><h1>Online shop</h1>"
        "<h2>Why iBoutique?</h2><p>Simple e-commerce.</p></body></html>")
SYNTAX = ("<b>Database error:</b> You have an error in your SQL syntax; check the manual that "
          "corresponds to your MySQL server version for the right syntax to use near '%' at line 1")
REGEX = "<b>Database error:</b> Got error 'parentheses not balanced' from regexp"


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
        if u.path not in ("/index.php", "/iboutique/index.php"):
            return self._send(404, "Not found")
        q = parse_qs(u.query, keep_blank_values=True)
        # CVE-2010-5020: index.php?page=<value> (no mod) — same sink behaviour as `key`.
        is_page = "page" in q and "mod" not in q
        if not is_page and q.get("mod", [""])[0] != "products":
            return self._send(200, HOME)
        key = q.get("page" if is_page else "key", [""])[0]
        page = "<html><body><h1>Products</h1>%s</body></html>"
        if MODE == "patched":
            return self._send(200, page % "<p>No product found</p>")
        if MODE == "alwayserr":
            return self._send(200, page % SYNTAX)
        m = RLIKE_RE.search(key)
        if m:
            if MODE == "vuln_norlike":
                return self._send(200, page % "<p>No product found</p>")
            a, b, s = (int(x) for x in m.groups())
            if a + b != s:
                return self._send(200, page % REGEX)
        if key.count("'") % 2 == 1:
            return self._send(200, page % SYNTAX)
        self._send(200, page % "<p>No product found</p>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
