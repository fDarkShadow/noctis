#!/usr/bin/env python3
"""TinyBB mock — CVE-2011-0443 (index.php?page=profile&id= SQL injection).

Emulates the profile query  SELECT * FROM members WHERE id='<id>'  on an
in-memory SQLite table; a hit prints "<name>'s Profile".

TINYBB_MODE:
  vuln     id concatenated into the query (QoD 75).
  patched  id bound as a parameter — injection text matches nothing.
  static   not vulnerable: prints a profile whatever id is — must stay clean.
TINYBB_DIR: install folder ("/tinybb" default, "" for web root).
"""
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("TINYBB_MODE", "patched")
BASE = os.environ.get("TINYBB_DIR", "/tinybb")
FOOT = "<div>Proudly powered by <a href='http://tinybb.net'>TinyBB</a></div>"

db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("CREATE TABLE members (id INTEGER, username TEXT)")
db.execute("INSERT INTO members VALUES (1, 'admin')")


def page(inner):
    return ("<html><body>%s%s</body></html>" % (inner, FOOT)).encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != BASE + "/index.php":
            return self._send(404, b"Not found")
        q = parse_qs(u.query, keep_blank_values=True)
        if q.get("page", [""])[0] != "profile":
            return self._send(200, page("<h1>TinyBB Powered Forum</h1>"))
        uid = q.get("id", [""])[0]
        if MODE == "static":
            return self._send(200, page("<h2>admin's Profile</h2>"))
        try:
            if MODE == "vuln":
                row = db.execute("SELECT username FROM members WHERE id='%s'" % uid).fetchone()
            else:
                row = db.execute("SELECT username FROM members WHERE id=?", (uid,)).fetchone()
        except sqlite3.Error:
            row = None
        if row:
            return self._send(200, page("<h2>%s's Profile</h2>" % row[0]))
        self._send(200, page("<p>Invalid user.</p>"))

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
