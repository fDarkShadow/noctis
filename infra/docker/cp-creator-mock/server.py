#!/usr/bin/env python3
"""cP Creator 2.7.1 mock — support ticket page with the "tickets" cookie SQL injection.

Vulnerable code (EDB-9726): index.php?page=support&task=ticket concatenates the
cookie into
  SELECT * FROM cp_tickets WHERE id='<tickets cookie>'
and prints the second column of the first row of a 9-column result. The query
really runs on an in-memory SQLite table; the MySQL-only tokens an injection
uses (0x… literals, concat()) are translated first. Cookies are decoded like
PHP < 7.4.5 (urldecode, "+" becomes a space).

CPC_MODE:
  vuln     — cookie concatenated into the query.
  magicq   — magic_quotes_gpc on: quotes in the cookie are escaped (not exploitable).
  patched  — cookie cast to an integer.
CPC_DIR: install directory prefix ("" = web root, default).
"""
import os
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CPC_MODE", "patched")
DIR = os.environ.get("CPC_DIR", "")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE cp_tickets (a, b, c, d, e, f, g, h, i)")
DB.execute("INSERT INTO cp_tickets VALUES ('1', 'Welcome ticket', 2, 3, 4, 5, 6, 7, 8)")


def to_sqlite(sql):
    sql = re.sub(r"0x([0-9a-fA-F]+)", lambda m: "CAST(x'%s' AS TEXT)" % m.group(1), sql)
    while True:
        new = re.sub(r"concat\(([^(),]+(?:\([^()]*\))?),([^()]+)\)", r"((\1)||(\2))", sql, flags=re.I)
        if new == sql:
            return sql
        sql = new


def cookie_value(header, name):
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return urllib.parse.unquote(v)
    return None


def ticket_title(raw):
    if MODE == "patched":
        m = re.match(r"\s*(-?\d+)", raw)
        raw = m.group(1) if m else "0"
    elif MODE == "magicq":
        raw = raw.replace("\\", "\\\\").replace("'", "\\'")
    try:
        if MODE == "magicq":
            # the escaped quote can never leave the string literal
            row = DB.execute("SELECT * FROM cp_tickets WHERE a=?", (raw,)).fetchone()
        else:
            row = DB.execute(to_sqlite("SELECT * FROM cp_tickets WHERE a='%s'" % raw)).fetchone()
    except sqlite3.Error:
        return None
    return None if row is None else str(row[1])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if u.path.rstrip("/") not in (DIR, DIR + "/index.php") and not (DIR == "" and u.path in ("/", "/index.php")):
            return self._send(404, "Not found")
        q = urllib.parse.parse_qs(u.query)
        footer = "<div id='footer'>Powered by cP Creator v2.7.1</div>"
        if q.get("page") == ["support"] and q.get("task") == ["ticket"]:
            raw = cookie_value(self.headers.get("Cookie"), "tickets")
            if raw is None:
                return self._send(200, "<html><body><h1>Support</h1><p>No ticket selected.</p>%s</body></html>" % footer)
            title = ticket_title(raw)
            if title is None:
                return self._send(200, "<html><body><h1>Support</h1><p>Ticket not found.</p>%s</body></html>" % footer)
            return self._send(200, "<html><body><h1>Support</h1><h2>Ticket: %s</h2>%s</body></html>" % (title, footer))
        self._send(200, "<html><body><h1>Home</h1>%s</body></html>" % footer)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
