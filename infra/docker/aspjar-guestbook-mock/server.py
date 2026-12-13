#!/usr/bin/env python3
"""ASPjar Guestbook admin login mock (CVE-2005-0423).

The login is checked against a real (in-memory SQLite) admin table:
  vuln    — the query is built by string concatenation, so `' or ''='` in
            Password logs in and a false condition does not.
  patched — the query is parameterised, so injected quotes are plain data.
Served at /guestbook/admin/login.asp.
"""
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("ASPJAR_MODE", "patched") == "vuln"
LOGIN_PATH = "/guestbook/admin/login.asp"

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE admin (name TEXT, pwd TEXT)")
DB.execute("INSERT INTO admin VALUES ('admin', 'Zq8-not-guessable-41')")

LOGIN = ("<html><head><title>Login Page</title></head><body>"
         "<form method='post' action='login.asp?Mode=login'>"
         "User: <input name='User'> Password: <input type='password' name='Password'>"
         "<input type='submit' name='Submit' value='Log In'></form></body></html>")
DENIED = ("<html><head><title>Login Page</title></head><body>"
          "<p>Invalid user name or password.</p></body></html>")
OK = ("<html><head><title>Login Page</title></head><body>"
      "<p>You are Logged in!</p></body></html>")


def check_login(user, pwd):
    try:
        if VULN_MODE:
            q = "SELECT * FROM admin WHERE name='%s' AND pwd='%s'" % (user, pwd)
            # the original app matches on the password column alone
            q = "SELECT * FROM admin WHERE pwd='%s'" % pwd if user == "" else q
            return DB.execute(q).fetchone() is not None
        return DB.execute("SELECT * FROM admin WHERE name=? AND pwd=?",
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
        if self.path.split("?")[0] == LOGIN_PATH:
            self._send(200, LOGIN)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        data = self.rfile.read(n).decode("latin1") if n else ""
        if self.path.split("?")[0] != LOGIN_PATH:
            return self._send(404, "Not found", "text/plain")
        form = parse_qs(data, keep_blank_values=True)
        user = form.get("User", [""])[0]
        pwd = form.get("Password", [""])[0]
        self._send(200, OK if check_login(user, pwd) else DENIED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
