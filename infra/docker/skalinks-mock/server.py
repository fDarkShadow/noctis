#!/usr/bin/env python3
"""SkaLinks 1.5 mock — admin/index.php (administrator login + IsAdmin() check).

Vulnerable code (EDB-7932):
  function IsAdmin() {
    SELECT * FROM `$table_name` WHERE `Name`='".$_COOKIE['adminname']."'
                                  AND `Password`='".$_COOKIE['pwd']."'
  }
The login form (admin_name / admin_password / Login) posts to admin/index.php, which sets
the adminname and pwd cookies and redirects to http://<host><dir>/admin/. Every admin page
runs IsAdmin() on those cookies: admin panel when a row matches, login form otherwise.
The queries run for real on an in-memory SQLite table (string concatenation vs bound
parameters), so any SQL the scanner sends is evaluated, not pattern-matched.

SKALINKS_MODE:
  vuln               — the login checks the account with the concatenated query before
                       setting the cookies; IsAdmin() is concatenated too.
  vuln_cookieonly    — the login sets the cookies for any input (no check); only IsAdmin()
                       queries the database (concatenated).
  vuln_nolink        — vuln, but the theme drops the "Powered by" footer link.
  vuln_dropctl       — vuln, but requests carrying a false "' OR A=B -- -" condition get
                       no reply, to exercise the scanner's control-lost branch.
  patched            — the login and IsAdmin() use bound parameters.
  patched_cookieonly — the login sets the cookies for any input; IsAdmin() uses bound
                       parameters (a NASL-style login check alone would report it).
SKALINKS_DIR: install directory prefix (default "/skalinks"; "" = web root).
"""
import os
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SKALINKS_MODE", "patched")
DIR = os.environ.get("SKALINKS_DIR", "/skalinks")
VULN = MODE.startswith("vuln")
COOKIE_ONLY = MODE.endswith("_cookieonly")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE skalinks_admins (ID INTEGER, Name TEXT, Password TEXT)")
DB.execute("INSERT INTO skalinks_admins VALUES (1, 'admin', 'Adm1nS3cret')")
DB.commit()

FALSE_COND = re.compile(r"' OR (\d+)=(\d+) -- -")


def is_admin(name, pw):
    """IsAdmin(): one row → admin."""
    try:
        if VULN:
            q = ("SELECT * FROM skalinks_admins WHERE Name='" + name
                 + "' AND Password='" + pw + "'")
            row = DB.execute(q).fetchone()
        else:
            row = DB.execute("SELECT * FROM skalinks_admins WHERE Name=? AND Password=?",
                             (name, pw)).fetchone()
    except sqlite3.Error:
        return False  # broken query → db_Row() returns false
    return row is not None


def false_cond(s):
    m = FALSE_COND.search(s)
    return bool(m) and m.group(1) != m.group(2)


def footer():
    if MODE == "vuln_nolink":
        return "SkaLinks 1.5 - Link Exchange Script"
    return '2005. Powered by <a href="http://www.skalinks.com/">SkaLinks</a> - Link Exchange Script'


def login_page(msg=""):
    return f"""<html>
<head><title>SkaLinks - Administration</title></head>
<body>
<h3>Administration</h3>
<font color="red">{msg}</font>
<form action="index.php" method="post">
<table>
<tr><td>Admin name:</td><td><input type="text" name="admin_name" value=""></td></tr>
<tr><td>Password:</td><td><input type="password" name="admin_password" value=""></td></tr>
<tr><td colspan="2"><input type="submit" name="Login" value="Login"></td></tr>
</table>
</form>
<p align="center"><small>{footer()}</small></p>
</body>
</html>"""


def admin_page():
    return f"""<html>
<head><title>SkaLinks - Administration</title></head>
<body>
<h3>SkaLinks Administration</h3>
<a href="index.php?action=categories">Categories</a> |
<a href="index.php?action=links">Links</a> |
<a href="index.php?action=editors">Editors</a> |
<a href="index.php?action=logout">Logout</a>
<p>Welcome, administrator.</p>
<p align="center"><small>{footer()}</small></p>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return urllib.parse.urlsplit(self.path).path

    def _cookies(self):
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = urllib.parse.unquote_plus(v.strip())  # PHP urldecode()
        return out

    def _drop(self):
        self.close_connection = True

    def do_GET(self):
        p = self._path()
        if p not in (DIR + "/admin/index.php", DIR + "/admin/"):
            self._send(404, "<h1>Not Found</h1>")
            return
        c = self._cookies()
        name, pw = c.get("adminname", ""), c.get("pwd", "")
        if MODE == "vuln_dropctl" and false_cond(name):
            self._drop()
            return
        if "adminname" in c and is_admin(name, pw):
            self._send(200, admin_page())
        else:
            self._send(200, login_page())

    def do_POST(self):
        p = self._path()
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if p not in (DIR + "/admin/index.php", DIR + "/admin/"):
            self._send(404, "<h1>Not Found</h1>")
            return
        if "Login" not in form:
            self.do_GET()
            return
        name = form.get("admin_name", [""])[0]
        pw = form.get("admin_password", [""])[0]
        if MODE == "vuln_dropctl" and false_cond(name):
            self._drop()
            return
        if COOKIE_ONLY or is_admin(name, pw):
            host = self.headers.get("Host") or "localhost"
            self._send(302, "", extra=[
                ("Set-Cookie", "adminname=" + urllib.parse.quote_plus(name)),
                ("Set-Cookie", "pwd=" + urllib.parse.quote_plus(pw)),
                ("Location", f"http://{host}{DIR}/admin/"),
            ])
        else:
            self._send(200, login_page("Wrong admin name or password"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
