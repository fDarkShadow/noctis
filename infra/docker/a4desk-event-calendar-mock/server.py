#!/usr/bin/env python3
"""A4Desk Event Calendar mock — admin/index.php 'eventid' SQL injection (CVE-2008-6104).

The vulnerable admin script pastes eventid, unquoted, into its event query
(BID 33835 / EDB-32803):

  SELECT id,title,eventdate,starttime,endtime,description FROM events WHERE id=<eventid>

and prints the second column (the title) in the edit form. The product's
source is not available; the six-column layout comes from the advisory PoC.

The SQL engine is emulated for the shapes a scanner sends:
  * a number                                → that event (or "Event not found")
  * -1 union [all] select c1,...,cN[-- -|#|--<end>]
        N == 6  → the UNION row; column values are evaluated for integers,
                  hex literals, a*b products and concat(...)
        N != 6  → "The used SELECT statements have a different number of columns"
  * anything else                           → generic MySQL syntax error

Modes (A4_MODE):
  vuln      raw eventid (the vulnerable code).
  patched   eventid cast to an integer: never an SQL error, no UNION row.
  reflect   honeypot: patched behaviour, but the raw eventid is echoed into the
            page and into a fake "SQL syntax" error.
A4_DIR (default "") is the install prefix, e.g. "/calendar".
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("A4_MODE", "patched")
DIR = os.environ.get("A4_DIR", "").rstrip("/")

EVENTS = {1: "Team meeting"}
SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to your "
          "MySQL server version for the right syntax to use near '%s' at line 1")
UNION = re.compile(r"^\s*-?\d+\s+union\s+(?:all\s+)?select\s+(.*?)\s*(?:--(?:\s.*)?|#.*)?$", re.I | re.S)

PAGE = """<html><head><title>A4Desk Event Calendar - Administration</title></head>
<body><h2>A4Desk Event Calendar Administration</h2>%s</body></html>
"""


class SqlError(Exception):
    pass


def split_top(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [c.strip() for c in out]


def evaluate(expr):
    e = expr.strip()
    if re.fullmatch(r"-?\d+", e):
        return e
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", e)
    if m and len(m.group(1)) % 2 == 0:
        return bytes.fromhex(m.group(1)).decode("latin-1")
    m = re.fullmatch(r"(\d+)\s*\*\s*(\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    m = re.fullmatch(r"concat\((.*)\)", e, re.I | re.S)
    if m:
        return "".join(evaluate(p) for p in split_top(m.group(1)))
    raise SqlError(SYNTAX % e[:80])


def lookup(raw):
    """Return the title the edit form shows for this eventid, or None."""
    if MODE != "vuln":
        m = re.match(r"\s*(-?\d+)", raw)
        return EVENTS.get(int(m.group(1)) if m else 0)
    if re.fullmatch(r"\s*-?\d+\s*", raw):
        return EVENTS.get(int(raw))
    m = UNION.match(raw)
    if not m:
        raise SqlError(SYNTAX % raw[:80])
    cols = split_top(m.group(1))
    if len(cols) != 6:
        raise SqlError("The used SELECT statements have a different number of columns")
    return evaluate(cols[1])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/admin/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        if "eventid" not in q:
            self._send(200, PAGE % '<ul><li><a href="index.php?eventid=1">Team meeting</a></li></ul>')
            return
        raw = q["eventid"]
        echo = ""
        if MODE == "reflect":
            echo = "<p>Event %s</p><p>%s</p>" % (raw, SYNTAX % raw)
        try:
            title = lookup(raw)
        except SqlError as e:
            self._send(200, PAGE % ("<b>Error:</b> " + html.escape(str(e))))
            return
        if title is None:
            self._send(200, PAGE % (echo + "<p>Event not found</p>"))
            return
        self._send(200, PAGE % (echo + '<form method="post" action="index.php">'
                                '<input type="text" name="title" value="%s"></form>' % title))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
