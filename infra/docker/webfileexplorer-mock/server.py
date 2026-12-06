#!/usr/bin/env python3
"""WebFileExplorer 3.1 mock (classic ASP web file manager) — body.asp login.

Product facts (commercial, source not public, no fix released; EDB-8382, NVD
CVE-2009-1323, the public detection and reference checks):
  - The install directory index has <title>WebFileExplorer v3.1</title> and sets the
    fileoptions cookie.
  - body.asp shows the login form; it posts login_name, dologin=yes, id (user name),
    pwd (password) and B1=Login back to body.asp.
  - The id field is concatenated into the SQL login query, which also checks pwd
    (EDB-8382 logs in as admin with a random password via id=admin' or '1=1).
  - After a good login, body.asp answers with the file browser, whose options panel
    has "Number of entries per page".
The login query really runs, on an in-memory SQLite table (a broken query = no row).

WFE_MODE:
  vuln           — id concatenated, pwd escaped (quotes doubled), as NVD describes.
  redirect       — injectable login whose good login answers 302 -> body.asp?folder=/
                   (no listing in the reply): only the outcome differential sees it (QoD 75).
  version_only   — v3.1 title but a parameterised login: only the version fallback fires (QoD 70).
  always_marker  — parameterised login whose login page always shows the
                   "Number of entries per page" text (FP shape of a single-probe check),
                   version hidden: must give no finding.
  patched        — parameterised login query, version hidden.
WFE_DIR: install directory prefix (default "/fileexplorer"; "" = web root).
"""
import os
import urllib.parse
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WFE_MODE", "patched")
DIR = os.environ.get("WFE_DIR", "/fileexplorer")
INJECTABLE = MODE in ("vuln", "redirect")
VERSION = "3.1" if MODE in ("vuln", "redirect", "version_only") else ""

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (uid INTEGER, id TEXT, pwd TEXT)")
DB.executemany("INSERT INTO users VALUES (?, ?, ?)",
               [(1, "admin", "Wfe!2009adm"), (2, "guest", "gu3st-files")])

INDEX = """<html><head><title>WebFileExplorer{v}</title></head>
<frameset rows="*"><frame src="body.asp" name="body"></frameset></html>"""

ENTRIES = """<form action="body.asp" method="get">Number of entries per page:
<select name="pagesize"><option>10</option><option selected>25</option><option>50</option></select></form>"""

LOGIN = """<html><head><title>WebFileExplorer</title></head><body>
<h3>Login</h3>{msg}
<form action="body.asp" method="post">
<input type="hidden" name="login_name" value="">
<input type="hidden" name="dologin" value="yes">
User: <input type="text" name="id"><br>
Password: <input type="password" name="pwd"><br>
<input type="submit" name="B1" value="Login"></form>{extra}</body></html>"""

LISTING = """<html><head><title>WebFileExplorer</title></head><body>
<table><tr><td>Folder: /</td></tr>
<tr><td><a href="body.asp?folder=/docs">docs</a></td><td>Folder</td></tr>
<tr><td><a href="body.asp?action=download&file=/readme.txt">readme.txt</a></td><td>1 KB</td></tr>
</table>
""" + ENTRIES + "</body></html>"

NOT_FOUND = "<h1>404 - File or directory not found.</h1>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _login(self, msg=""):
        extra = ENTRIES if MODE == "always_marker" else ""
        return LOGIN.format(msg=msg, extra=extra)

    def do_GET(self):
        p = urllib.parse.urlsplit(self.path).path
        if p in (DIR + "/", DIR + "/default.asp") or (DIR and p == DIR):
            v = " v" + VERSION if VERSION else ""
            return self._send(200, INDEX.format(v=v),
                              headers=[("Set-Cookie", "fileoptions=max; path=/")])
        if p == DIR + "/body.asp":
            return self._send(200, self._login())
        self._send(404, NOT_FOUND)

    def _rows(self, user, pw):
        if INJECTABLE:
            # id concatenated; pwd escaped by doubling quotes.
            q = "SELECT uid FROM users WHERE id='%s' AND pwd='%s'" % (user, pw.replace("'", "''"))
            try:
                return DB.execute(q).fetchall()
            except sqlite3.Error:
                return []
        return DB.execute("SELECT uid FROM users WHERE id=? AND pwd=?", (user, pw)).fetchall()

    def do_POST(self):
        p = urllib.parse.urlsplit(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if p != DIR + "/body.asp":
            return self._send(404, NOT_FOUND)
        if form.get("dologin", [""])[0] != "yes":
            return self._send(200, self._login())
        if self._rows(form.get("id", [""])[0], form.get("pwd", [""])[0]):
            if MODE == "redirect":
                return self._send(302, "", headers=[("Location", "body.asp?folder=/")])
            return self._send(200, LISTING)
        self._send(200, self._login("<p><b>Wrong user name or password.</b></p>"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
