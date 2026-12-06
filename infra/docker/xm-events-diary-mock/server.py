#!/usr/bin/env python3
"""Mock for ASP-DEv XM Events Diary — CVE-2008-5923 / CVE-2008-5924 / CVE-2008-5925.

The classic ASP application lists events from an Access database (diary.mdb)
with queries that splice the `cat` parameter between quotes:
    default.asp?cat=<cat>       -> SELECT ... FROM events WHERE category='<cat>'   (CVE-2008-5923)
    diary_viewC.asp?cat=<cat>   -> same lookup on the category view page          (CVE-2008-5924)
A broken query makes IIS print the ADO/JET error block (error '80040e14',
"Syntax error in string in query expression ..."). The database file itself
sits under the web root and is downloadable (CVE-2008-5925).

The queries really run on an in-memory SQLite database; a SQLite error is
rendered as the JET error page IIS shows.

DIARY_MODE:
  vuln     — `cat` spliced raw, diary.mdb served (Range supported, like IIS)
  patched  — quotes doubled before splicing, diary.mdb answers 404
  noisy    — TN: every listing page shows the JET error, whatever the input
             (broken install); diary.mdb answers 404
  numeric  — cat spliced UNQUOTED (WHERE id=<cat>): a lone quote gives the
             unterminated-string error, a doubled one "missing operator"
  waf      — TN: like vuln, but a WAF answers 403 to any doubled quote, so the
             control never reaches the application
DIARY_DIR  — install directory (default /diary; "" = web root)
"""
import os
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DIARY_MODE", "patched")
BASE = os.environ.get("DIARY_DIR", "/diary").rstrip("/")
FOOTER = 'Powered by ASP-DEv XM Diary'

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE events (id INTEGER, title TEXT, category TEXT, edate TEXT)")
DB.executemany(
    "INSERT INTO events VALUES (?,?,?,?)",
    [(1, "Board meeting", "work", "2008-12-01"), (2, "Christmas party", "social", "2008-12-20")],
)

# Jet 4.0 file header: 4 bytes, "Standard Jet DB\0", version, then page data.
MDB = b"\x00\x01\x00\x00Standard Jet DB\x00\x01\x00\x00\x00" + bytes(range(256)) * 8


def jet_error(where, page):
    # JET: an odd number of quotes leaves a string open; anything else that
    # fails to parse is reported as a missing operator.
    kind = "Syntax error in string in query expression" if where.count("'") % 2 else \
        "Syntax error (missing operator) in query expression"
    return (
        '<font face="Arial" size=2>\n<p>Microsoft JET Database Engine</font> '
        "<font face=\"Arial\" size=2>error '80040e14'</font>\n<p>\n"
        '<font face="Arial" size=2>' + kind + ' '
        "'" + where + "'.</font>\n<p>\n"
        '<font face="Arial" size=2>' + page + "</font><font face=\"Arial\" size=2>, line 42</font>\n"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "Microsoft-IIS/6.0")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _listing(self, page, cat):
        head = "<html><head><title>XM Events Diary</title></head><body><h1>Events Diary</h1>\n"
        foot = "<hr><small>" + FOOTER + "</small></body></html>\n"
        if MODE == "noisy":
            return 500, head + jet_error("category='o'brien'", page)
        if cat is None:
            rows = DB.execute("SELECT title, edate FROM events ORDER BY edate").fetchall()
        else:
            if MODE == "numeric":
                where = "id=" + cat
            else:
                if MODE not in ("vuln", "waf"):
                    cat = cat.replace("'", "''")
                where = "category='" + cat + "'"
            try:
                rows = DB.execute("SELECT title, edate FROM events WHERE " + where + " ORDER BY edate").fetchall()
            except sqlite3.Error:
                # IIS has already flushed the page head when the recordset opens.
                return 500, head + jet_error(where, page)
        body = "".join("<p>%s — %s</p>\n" % (t, d) for t, d in rows) or "<p>No events.</p>\n"
        return 200, head + body + foot

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        path = url.path
        qs = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        cat = qs["cat"][0] if "cat" in qs else None
        if MODE == "waf" and cat is not None and "''" in cat:
            return self._send(403, "<html><body><h1>403 Forbidden</h1>Request blocked.</body></html>")
        pages = {BASE + "/default.asp", BASE + "/diary_viewC.asp"}
        if BASE == "":
            pages.add("/")
        if path.lower() in {p.lower() for p in pages}:
            page = path if path != "/" else "/default.asp"
            code, body = self._listing(page, cat)
            return self._send(code, body)
        if path.lower() == (BASE + "/diary.mdb").lower() and MODE in ("vuln", "numeric", "waf"):
            rng = self.headers.get("Range", "")
            if rng.startswith("bytes="):
                a, _, b = rng[6:].partition("-")
                a = int(a or 0)
                b = min(int(b) if b else len(MDB) - 1, len(MDB) - 1)
                return self._send(206, MDB[a:b + 1], "application/msaccess",
                                  {"Content-Range": "bytes %d-%d/%d" % (a, b, len(MDB))})
            return self._send(200, MDB, "application/msaccess")
        self._send(404, "<html><body><h1>The page cannot be found</h1></body></html>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
