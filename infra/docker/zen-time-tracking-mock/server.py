#!/usr/bin/env python3
"""Zen Time Tracking mock (CVE-2010-1053).

managerlogin.php checks a real (in-memory SQLite) manager table:
  vuln    — the query is built by string concatenation, so `' or' 1=1` in
            username/password is a tautology and `' or' 0=1` is not.
  patched — the query is parameterised, so injected quotes are plain data.
Served under /ZenTimeTracking and /zentimetracking.
"""
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("ZENTIME_MODE", "patched") == "vuln"
ROOTS = ("/ZenTimeTracking", "/zentimetracking")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE manager (username TEXT, password TEXT)")
DB.execute("INSERT INTO manager VALUES ('manager', 'Zq8-not-guessable-41')")

INDEX = ("<html><head><title>Zen Time Tracking</title></head><body>"
         "<h1>Zen Time Tracking</h1><a href='managerlogin.php'>Manager login</a></body></html>")
LOGIN = ("<html><head><title>Zen Time Tracking - Manager Login</title></head><body>"
         "<form method='post' action='managerlogin.php'>User: <input name='username'>"
         "Password: <input type='password' name='password'></form></body></html>")
DENIED = ("<html><head><title>Zen Time Tracking</title></head><body>"
          "<p>Invalid username or password.</p></body></html>")
MENU = ("<html><head><title>Zen Time Tracking - Manager</title></head><body>"
        "<ul><li>Create Group</li><li>Assign Group</li><li>Log Off</li></ul></body></html>")


def check_login(user, pwd):
    try:
        if VULN_MODE:
            q = "SELECT * FROM manager WHERE username='%s' AND password='%s'" % (user, pwd)
            return DB.execute(q).fetchone() is not None
        return DB.execute("SELECT * FROM manager WHERE username=? AND password=?",
                          (user, pwd)).fetchone() is not None
    except sqlite3.Error:
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        p = self.path.split("?")[0]
        for r in ROOTS:
            if p.startswith(r + "/"):
                return p[len(r):]
        return None

    def do_GET(self):
        r = self._route()
        if r == "/index.php": self._send(200, INDEX)
        elif r == "/managerlogin.php": self._send(200, LOGIN)
        else: self._send(404, "Not found", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        data = self.rfile.read(n).decode("latin1") if n else ""
        if self._route() != "/managerlogin.php":
            return self._send(404, "Not found", "text/plain")
        form = parse_qs(data, keep_blank_values=True)
        ok = check_login(form.get("username", [""])[0], form.get("password", [""])[0])
        self._send(200, MENU if ok else DENIED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
