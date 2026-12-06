#!/usr/bin/env python3
"""Mock for CVE-2008-6328 — Butterfly Organizer 2.0.0 / 2.0.1 view.php id SQL injection.

Vuln (view.php, no authentication):
    SELECT * FROM <mytable> WHERE id=<id>
(id unquoted; every category table has 10 columns: id, date, reference, name, url,
username, password, notes, other, lastmodified) and the first row's columns id … other
are printed raw in the "Site Details" table. A failed query prints an empty table (no
error text). A tiny expression evaluator emulates MySQL/MariaDB for the UNION SELECT row
(0x hex literals, integers, a*b, CONCAT()); "-- " / "#" comment the rest out.
index.php links each category table as viewdb2.php?mytable=<table>.
Patched: id is cast to an integer before the query (no fixed release exists; this is
what a hardened install looks like) — the UNION never runs.
Reflect (TN): the raw id is echoed back unevaluated in the Site Details table.
BO_DIR (e.g. /organizer) serves the application under a sub-directory.
BO_TABLES (default test_category) is the comma-separated list of tables index.php links,
each optionally "name:columns" (default 10), so an install whose test_category was
deleted (BO_TABLES=work_accounts) or that shares its database with another
application's table sorted first (BO_TABLES=aa_log:3,work_accounts) can be emulated.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BO_MODE", "patched")
BASE = os.environ.get("BO_DIR", "").rstrip("/")
NCOLS = 10
TABLES = {}
for _t in os.environ.get("BO_TABLES", "test_category").split(","):
    _name, _, _cols = _t.strip().partition(":")
    if _name:
        TABLES[_name] = int(_cols or NCOLS)
ROW1 = ["1", "05.04.2008", "testaccount", "Test Account", "http://www.google.com",
        "username", "password", "some notes here", "maybe I should find some <lorem ipsum> text",
        "April 9, 2008, 11:14 pm"]
LABELS = ["ID", "Date", "Reference", "Name", "URL Address", "Username", "Password",
          "Notes", "Other"]
TOP = ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.1//EN" '
       '"http://www.w3.org/TR/xhtml11/DTD/xhtml11.dtd">\n<html><head>'
       '<title>Butterfly Organizer 2.0.1</title></head>\n<body><div id="wrap">'
       '<div id="header"><strong>Butterfly Organizer 2.0.1</strong></div>'
       '<div id="content"><div id="targetArea">\n')
BOTTOM = '</div></div></div></body></html>\n'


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
    return [x.strip() for x in out]


def ev(e):
    e = e.strip()
    m = re.fullmatch(r"(?i)concat\((.*)\)", e, re.S)
    if m:
        return "".join(ev(x) for x in split_top(m.group(1)))
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", e)
    if m and len(m.group(1)) % 2 == 0:
        return bytes.fromhex(m.group(1)).decode("latin1")
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"-?\d+", e):
        return e
    raise SqlError("syntax")


def strip_comment(s):
    return re.sub(r"(?:--\s.*|#.*)$", "", s, flags=re.S).strip()


def table_rows(table):
    if table not in TABLES:
        raise SqlError("no such table")
    return {1: ROW1} if table == "test_category" else {}


def run_query(table, raw_id):
    """Rows of SELECT * FROM <table> WHERE id=<raw_id>."""
    rows_by_id = table_rows(table)
    q = strip_comment(raw_id)
    m = re.fullmatch(r"(-?\d+)", q)
    if m:
        row = rows_by_id.get(int(m.group(1)))
        return [row] if row else []
    m = re.fullmatch(r"(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*)", q, re.I | re.S)
    if not m:
        raise SqlError("syntax")
    rows = []
    first = rows_by_id.get(int(m.group(1)))
    if first:
        rows.append(first)
    cols = split_top(m.group(2))
    if len(cols) != TABLES[table]:
        raise SqlError("The used SELECT statements have a different number of columns")
    rows.append([ev(c) for c in cols])
    return rows


def details(row, mytable):
    row = row or [""] * NCOLS
    out = "<h2>Site Details</h2><table cellspacing='1' cellpadding='2' id='tableCategories'>"
    for label, val in zip(LABELS, row):
        out += "<tr><td class='td_title'>" + label + ":</td><td class='td_content'>" + val + "</td></tr>"
    out += "</table>\n<div class=\"menubar\"><a href=\"addedit.php?id=" + row[0] + "&amp;mytable=" \
        + mytable + "\" class=\"bsButton\">Edit</a> <a href=\"viewdb2.php?mytable=" + mytable \
        + "\" class=\"bsButton\">Back to main category</a></div>\n"
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if url.path in (BASE + "/", BASE + "/index.php"):
            links = "".join('<tr><td><a href="viewdb2.php?mytable=' + t + '">'
                            + t.replace("_", " ") + ' (1)</a></td></tr>' for t in TABLES)
            return self._send(200, TOP + "<h2>Categories</h2><table class='stripeMe'>"
                              + links + "</table>" + BOTTOM)
        if url.path != BASE + "/view.php":
            return self._send(404, "<h1>Not Found</h1>")
        mytable = q.get("mytable", [""])[0]
        raw_id = q.get("id", [""])[0]
        if MODE == "reflect":
            row = [raw_id] + [""] * (NCOLS - 1)
            return self._send(200, TOP + details(row, mytable) + BOTTOM)
        if MODE == "patched":
            m = re.match(r"\s*([+-]?\d+)", raw_id)
            raw_id = m.group(1) if m else "0"
        try:
            rows = run_query(mytable, raw_id)
        except SqlError:
            rows = []
        # mysql_fetch_array() on the result: first row only
        return self._send(200, TOP + details(rows[0] if rows else None, mytable) + BOTTOM)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
