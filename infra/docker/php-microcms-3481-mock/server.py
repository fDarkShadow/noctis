#!/usr/bin/env python3
"""PHP MicroCMS 1.0.1 login.php SQL injection mock (CVE-2010-3481).

Reconstructed from the advisory: login.php builds
  SELECT ... FROM accounts WHERE user_name = '<user_name>' AND password = AES_ENCRYPT('<password>', key)
from the POST fields (magic_quotes_gpc off); a matching row logs in and answers
"Location: index.php", otherwise the login page is shown again. The mock runs the query for real on
in-memory sqlite3 (string-built in vuln mode, parameterised in patched mode).

MICROCMS_MODE:
  vuln     concatenated query
  patched  parameterised query
  anyredir honeypot: every POST to login.php redirects to index.php (true and false logins alike)
MICROCMS_DIR: CMS folder, default "/cms"; other paths answer 404.
"""
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MICROCMS_MODE", "patched")
DIR = os.environ.get("MICROCMS_DIR", "/cms")
LOGIN = DIR + "/login.php"

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE accounts (user_name TEXT, password TEXT)")
DB.execute("INSERT INTO accounts VALUES ('admin', 'S3cr3t-never-guessed')")

FORM = (
    "<html><head><title>PHP MicroCMS - Login</title></head><body>"
    "<form method='post' action='login.php'>"
    "<input type='text' name='user_name' /><input type='password' name='password' />"
    "<input type='submit' name='submit' value='Login' /></form>"
    "<div id='footer'>Powered by PHP MicroCMS 1.0.1 - <a href='http://www.apphp.com'>ApPHP</a></div>"
    "</body></html>"
)


def authenticate(user, password):
    if MODE == "vuln":
        sql = "SELECT * FROM accounts WHERE user_name = '%s' AND password = '%s'" % (user, password)
        try:
            return DB.execute(sql).fetchone() is not None
        except sqlite3.Error:
            return False
    return DB.execute("SELECT * FROM accounts WHERE user_name = ? AND password = ?", (user, password)).fetchone() is not None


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
        if urlsplit(self.path).path == LOGIN:
            self._send(200, FORM)
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        if urlsplit(self.path).path != LOGIN:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        length = int(self.headers.get("Content-Length", 0))
        f = parse_qs(self.rfile.read(length).decode(), keep_blank_values=True)
        user = f.get("user_name", [""])[0]
        password = f.get("password", [""])[0]
        if f.get("submit", [""])[0] == "Login" and user and password and (MODE == "anyredir" or authenticate(user, password)):
            self._send(302, "", {"Location": "index.php", "Set-Cookie": "PHPSESSID=0123456789abcdef; path=/"})
        else:
            self._send(200, FORM)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
