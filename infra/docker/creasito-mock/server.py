#!/usr/bin/env python3
"""Creasito 1.3.16 mock — admin/checkuser.php login SQL injection (CVE-2009-4925).

Vulnerable code: checkuser.php builds
  SELECT * FROM utenti WHERE username='<username>' AND password='<password>'
from the POST fields and, when a row comes back, stores the login in the PHP
session; admin/amministrazione.php then shows the admin area to that session.
The query really runs on an in-memory SQLite table (MySQL "#" comments are
translated to "-- "). Sessions are keyed by the PHPSESSID cookie.

CRE_MODE: open_admin — admin area served without login (control must stop the finding); vuln (default patched) — concatenated query; patched — bound parameters.
CRE_DIR: install directory prefix ("" = web root).
"""
import hashlib
import os
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CRE_MODE", "patched")
DIR = os.environ.get("CRE_DIR", "")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE utenti (username, password)")
DB.execute("INSERT INTO utenti VALUES ('admin', ?)", (hashlib.sha256(b"s3cret-not-guessable").hexdigest(),))
SESSIONS = set()


def login_ok(user, pwd):
    try:
        if MODE in ("vuln", "open_admin"):
            sql = "SELECT * FROM utenti WHERE username='%s' AND password='%s'" % (user, pwd)
            sql = re.sub(r"#\s*$", "-- ", sql)
            sql = re.sub(r"#.*", "-- ", sql)
            return DB.execute(sql).fetchone() is not None
        return DB.execute("SELECT * FROM utenti WHERE username=? AND password=?", (user, pwd)).fetchone() is not None
    except sqlite3.Error:
        return False


def session_id(header):
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == "PHPSESSID":
            return v
    return None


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
            return self._send(200, "<html><body><h1>Home</h1><div>&copy; <a>Portale e-commerce Creasito </a>1.3.16</div></body></html>")
        if path == DIR + "/admin/amministrazione.php":
            if MODE == "open_admin" or session_id(self.headers.get("Cookie")) in SESSIONS:
                return self._send(200, "<html><body><td>>ADMIN AREA<</td><a>>Cambio Password <</a></body></html>")
            return self._send(302, "", {"Location": DIR + "/admin/index.php"})
        self._send(404, "Not found")

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"))
        if path != DIR + "/admin/checkuser.php":
            return self._send(404, "Not found")
        user = (form.get("username") or [""])[0]
        pwd = (form.get("password") or [""])[0]
        if login_ok(user, pwd):
            sid = session_id(self.headers.get("Cookie"))
            if sid:
                SESSIONS.add(sid)
            return self._send(302, "", {"Location": DIR + "/admin/amministrazione.php"})
        self._send(302, "", {"Location": DIR + "/admin/index.php?err=1"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
