#!/usr/bin/env python3
"""CSP MySQL User Manager (C.M.U.M.) 2.3.1 mock — admin login page + login.php.

CMUM_MODE:
  vuln          — login.php builds its query from the raw user name (2.x):
                  SELECT * FROM cmum_admins WHERE username='<user>' AND password='<sha1>'
                  emulated for "<x>' or A=B limit 1-- -": A == B selects the (enabled)
                  admin row → 302 home.php, otherwise → 302 index.php?error=1.
  vuln_disabled — same, but the first admin row is disabled → 302 index.php?error=3,
                  and the "clean login" setting blanks the page title.
  vuln_dropctl  — vuln, but the false-condition request gets no reply (connection
                  closed), to exercise the scanner's control-lost branch.
  anylogin      — (control case) any login opens a session → 302 home.php.
  patched       — the user name is escaped: only admin/password logs in, anything
                  else → 302 index.php?error=1.
CMUM_DIR: install directory prefix (default "", i.e. the web root).
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CMUM_MODE", "patched")
DIR = os.environ.get("CMUM_DIR", "")
CLEAN = MODE == "vuln_disabled"

ADMIN = {"username": "admin", "password": "password", "enabled": MODE != "vuln_disabled"}

INJ = re.compile(r"^.*?' or (\d+)=(\d+) limit 1-- -$", re.S)


def page():
    title = "&nbsp;" if CLEAN else "CSP MySQL User Manager"
    header = "" if CLEAN else "CSP MySQL User Manager"
    footer = "" if CLEAN else "v2.3.1"
    return f"""<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<title>{title}</title>
<link href="css/main.css" rel="stylesheet" type="text/css">
</head>
<body onLoad="focus();dologin.loginuser.focus()">
<table width="300" border="0" cellspacing="0" cellpadding="0" align="center">
  <tr><td height="24"><h1><a href="index.php">{header}</a></h1></td></tr>
  <tr><td>
    <form name="dologin" action="login.php" method="post">
    Username:<br>
    <input type="text" name="loginuser" size="25"><br><br>
    Password:<br>
    <input type="password" name="loginpass" size="25"><br><br>
    <input type="submit" value="Login" id="submit">
    </form>
  </td></tr>
  <tr><td><center><font size="-2">{footer}</font></center></td></tr>
</table>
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
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, loc):
        self._send(302, "", extra={"Location": loc, "Set-Cookie": "PHPSESSID=0123456789abcdef0123456789; path=/"})

    def _path(self):
        return urllib.parse.urlsplit(self.path).path

    def do_GET(self):
        p = self._path()
        if p in (DIR + "/index.php", DIR + "/"):
            self._send(200, page())
        else:
            self._send(404, "<h1>Not Found</h1>")

    def _row_matches(self, user, pw):
        """Return the admin row the login query selects, or None."""
        if MODE == "anylogin":
            return ADMIN
        if MODE == "patched":
            if user == ADMIN["username"] and pw == ADMIN["password"]:
                return ADMIN
            return None
        m = INJ.match(user)
        if m:
            return ADMIN if m.group(1) == m.group(2) else None
        if "'" in user:
            return None  # any other quote breaks the query → mysql_num_rows(false)
        if user == ADMIN["username"] and pw == ADMIN["password"]:
            return ADMIN
        return None

    def do_POST(self):
        p = self._path()
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if p != DIR + "/login.php":
            self._send(404, "<h1>Not Found</h1>")
            return
        user = form.get("loginuser", [""])[0]
        pw = form.get("loginpass", [""])[0]
        if not user or not pw:
            self._redirect("index.php?error=2")
            return
        if MODE == "vuln_dropctl":
            m = INJ.match(user)
            if m and m.group(1) != m.group(2):
                self.close_connection = True
                return
        row = self._row_matches(user, pw)
        if row is None:
            self._redirect("index.php?error=1")
        elif not row["enabled"]:
            self._redirect("index.php?error=3")
        else:
            self._redirect("home.php")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
