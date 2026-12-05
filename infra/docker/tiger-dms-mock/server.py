#!/usr/bin/env python3
"""Tiger DMS (Tiger Document Management System) mock — login.php.

Vulnerable code (EDB-8571, login.php):
  SELECT * FROM users where username='$r_username' and password='$r_password'
  mysql_num_rows == 1 → session + header("Location: index.php")
A failed login re-displays the login page (200).

TIGERDMS_MODE:
  vuln         — the query is built from the raw fields; emulated for
                 "<x>' or A=B limit 1-- -" in the user name: A == B selects one row →
                 302 Location: index.php, otherwise the login page again.
  vuln_nolink  — vuln, but the theme drops the "Powered by" footer link (only the
                 product name next to the login form remains).
  vuln_dropctl — vuln, but the false-condition request gets no reply (connection
                 closed), to exercise the scanner's control-lost branch.
  anylogin     — (control case) any login opens a session → 302 index.php.
  patched      — the fields are escaped: only admin/admin logs in.
TIGERDMS_DIR: install directory prefix (default "/dms"; "" = web root).
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TIGERDMS_MODE", "patched")
DIR = os.environ.get("TIGERDMS_DIR", "/dms")

USERS = [{"username": "admin", "password": "admin"},
         {"username": "jdoe", "password": "s3cret"}]

INJ = re.compile(r"^.*?' or (\d+)=(\d+) limit 1-- -$", re.S)


def page(msg=""):
    footer = ("Tiger DMS 1.0" if MODE == "vuln_nolink"
              else 'Powered by <a href="http://www.tigerdms.com">Tiger DMS</a>')
    return f"""<html>
<head><title>Tiger DMS - Login</title>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1"></head>
<body>
<center>
<form action="login.php" method="post">
<table border="0">
<tr><td colspan="2"><b>{msg}</b></td></tr>
<tr><td>Username:</td><td><input type="text" name="username"></td></tr>
<tr><td>Password:</td><td><input type="password" name="password"></td></tr>
<tr><td colspan="2"><input type="submit" name="login" value="Submit"></td></tr>
</table>
</form>
<br><small>{footer}</small>
</center>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "PHPSESSID=0123456789abcdef0123456789abcdef; path=/")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return urllib.parse.urlsplit(self.path).path

    def do_GET(self):
        p = self._path()
        if p == DIR + "/login.php":
            self._send(200, page())
        elif p in (DIR + "/", DIR + "/index.php"):
            self._send(302, "", extra={"Location": "login.php"})
        else:
            self._send(404, "<h1>Not Found</h1>")

    def _rows(self, user, pw):
        """Number of rows the login query returns."""
        if MODE == "anylogin":
            return 1
        if MODE == "patched":
            return sum(1 for u in USERS if u["username"] == user and u["password"] == pw)
        m = INJ.match(user)
        if m:
            return 1 if m.group(1) == m.group(2) else 0
        if "'" in user or "'" in pw:
            return 0  # any other quote breaks the query → mysql_num_rows(false)
        return sum(1 for u in USERS if u["username"] == user and u["password"] == pw)

    def do_POST(self):
        p = self._path()
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if p != DIR + "/login.php":
            self._send(404, "<h1>Not Found</h1>")
            return
        if "username" not in form:
            self._send(200, page())
            return
        user = form.get("username", [""])[0]
        pw = form.get("password", [""])[0]
        if MODE == "vuln_dropctl":
            m = INJ.match(user)
            if m and m.group(1) != m.group(2):
                self.close_connection = True
                return
        if self._rows(user, pw) == 1:
            self._send(302, "", extra={"Location": "index.php"})
        else:
            self._send(200, page("Wrong username or password"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
