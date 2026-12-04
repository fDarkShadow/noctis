#!/usr/bin/env python3
"""AdMentor admin login mock (CVE-2002-0308).

The login is checked against a real (in-memory SQLite) admin table:
  vuln    — the query is built by string concatenation, as in AdMentor 2.11,
            so `' or ''='` in userid/pwd logs in and a false condition does not.
  patched — the query is parameterised, so injected quotes are plain data.
Served under /admentor, /ads/admentor (NASL defaults) at admin/admin.asp.
"""
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("ADMENTOR_MODE", "patched") == "vuln"
LOGIN_PATHS = ("/admentor/admin/admin.asp", "/ads/admentor/admin/admin.asp")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE admin (userid TEXT, pwd TEXT)")
DB.execute("INSERT INTO admin VALUES ('admin', 'Zq8-not-guessable-41')")

LOGIN = ("<html><head><title>AdMentor Login</title></head><body>"
         "<form method='post' action='admin.asp?login=yes'>"
         "User: <input name='userid'> Password: <input type='password' name='pwd'>"
         "<input type='submit' name='B1' value='Submit'></form></body></html>")
DENIED = ("<html><head><title>AdMentor Login</title></head><body>"
          "<p>Wrong user name or password.</p></body></html>")
MENU = ("<html><head><title>AdMentor Menu</title></head><body>"
        "<h2>Welcome to AdMentor</h2><p>Admin interface</p>"
        "<ul><li>Banners</li><li>Campaigns</li><li>Statistics</li></ul></body></html>")


def check_login(user, pwd):
    try:
        if VULN_MODE:
            q = "SELECT * FROM admin WHERE userid='%s' AND pwd='%s'" % (user, pwd)
            return DB.execute(q).fetchone() is not None
        return DB.execute("SELECT * FROM admin WHERE userid=? AND pwd=?",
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

    def do_GET(self):
        if self.path.split("?")[0] in LOGIN_PATHS:
            self._send(200, LOGIN)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        data = self.rfile.read(n).decode("latin1") if n else ""
        if self.path.split("?")[0] not in LOGIN_PATHS:
            return self._send(404, "Not found", "text/plain")
        form = parse_qs(data, keep_blank_values=True)
        user = form.get("userid", [""])[0]
        pwd = form.get("pwd", [""])[0]
        self._send(200, MENU if check_login(user, pwd) else DENIED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
