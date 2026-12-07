#!/usr/bin/env python3
"""TT Web Site Manager 0.5 mock — index.php tt_name login SQL injection (CVE-2009-4732).

Vulnerable code builds
  SELECT * FROM users WHERE name='<tt_name>' AND password='<tt_userpassword>'
and redirects to ttsite.php when a row comes back. The query really runs on an
in-memory SQLite table.

TT_MODE: vuln (default patched) — concatenated query; patched — bound parameters;
         redirect_all — every POST redirects to ttsite.php (control must stop the finding).
TT_DIR: install directory prefix ("" = web root).
"""
import hashlib
import os
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TT_MODE", "patched")
DIR = os.environ.get("TT_DIR", "")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (name, password)")
DB.execute("INSERT INTO users VALUES ('admin', ?)", (hashlib.sha256(b"s3cret-not-guessable").hexdigest(),))

FORM = ("<html><body><form method='post' action='index.php'>"
        "<input name='tt_name'><input type='password' name='tt_userpassword'>"
        "<input type='submit' name='action' value='Log me in'></form></body></html>")


def login_ok(user, pwd):
    try:
        if MODE == "vuln":
            sql = "SELECT * FROM users WHERE name='%s' AND password='%s'" % (user, pwd)
            return DB.execute(sql).fetchone() is not None
        return DB.execute("SELECT * FROM users WHERE name=? AND password=?", (user, pwd)).fetchone() is not None
    except sqlite3.Error:
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path in (DIR + "/index.php", DIR + "/") or (DIR == "" and path == "/"):
            return self._send(200, FORM)
        self._send(404, "Not found")

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"))
        if path != DIR + "/index.php":
            return self._send(404, "Not found")
        user = (form.get("tt_name") or [""])[0]
        pwd = (form.get("tt_userpassword") or [""])[0]
        if MODE == "redirect_all" or login_ok(user, pwd):
            return self._send(302, "", {"Location": "ttsite.php"})
        self._send(200, FORM + "<p>Login failed</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
