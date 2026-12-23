#!/usr/bin/env python3
"""Mock for the MegaCMS province lookup (CVE-2026-3325), backed by SQLite.

MEGA_MODE: vuln (numeric context), vuln_quoted, patched (bound parameter), intcast, random (reply changes),
ratelimit (every reply after the third is a "too many requests" page).
"""
import os
import random
import re
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MEGA_MODE", "patched")
HITS = [0]


def lookup(value):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE provincias (id INTEGER, territorio TEXT, nombre TEXT)")
    db.execute("INSERT INTO provincias VALUES (28, '1', 'Madrid'), (8, '1', 'Barcelona')")
    base = "SELECT id, nombre FROM provincias WHERE "
    try:
        if MODE == "vuln":
            rows = db.execute(base + "CAST(territorio AS INTEGER) = " + value).fetchall()
        elif MODE == "vuln_quoted":
            rows = db.execute(base + "territorio = '" + value + "'").fetchall()
        elif MODE == "intcast":
            digits = re.match(r"\s*\d*", value).group().strip() or "0"
            rows = db.execute(base + "territorio = ?", (digits,)).fetchall()
        else:
            rows = db.execute(base + "territorio = ?", (value,)).fetchall()
    except sqlite3.Error:
        rows = []
    return "".join('<option value="%d">%s</option>' % row for row in rows) or '<option value="">--</option>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not Found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if self.path != "/web_comunications/cms/get_provincias":
            return self._send(404, "Not Found")
        body = lookup(form.get("id_territorio", [""])[0])
        if MODE == "random":
            body += "<!-- %d -->" % random.randrange(10**9)
        HITS[0] += 1
        if MODE == "ratelimit" and HITS[0] > 3:
            body = "Too many requests"
        return self._send(200, body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
