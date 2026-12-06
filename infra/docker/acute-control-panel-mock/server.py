#!/usr/bin/env python3
"""Acute Control Panel mock — <dir>/ home page + <dir>/acute-cp/ admin login.

Vulnerable code (EDB-8291, acute-cp/admin_settings.php in 1.0.0): the POSTed user name
and password (strtolower'ed) are concatenated into
  SELECT id,username,password,email,fullname,permissions FROM `users`
  WHERE username='$username' AND password='$password'
and exactly one matching row opens the admin session: the page then says
"You are now logged in use the admin pages ..." and the navigation lists the admin
pages, Logout included. The query really runs, on an in-memory SQLite table holding
the product's default account (a broken query = no row).

The 1.1 update (SourceForge acutecp 1.1.1, the "patched" mode) rejects a field holding
any of & < > % * , . ' with a bare "Error" (isValidData) and md5()s the password.

ACP_MODE:
  vuln         — 1.0.0: fields concatenated into the query, generator "acute-cp 1.0.0".
  vuln_dropctl — vuln, but a login whose user name holds a false N=M condition gets
                 no reply (connection closed), to exercise the control-lost branch.
  magicquotes  — 1.0.0 under magic_quotes_gpc: quotes arrive escaped, the injection
                 cannot break out of the string (only the version identifies it).
  anylogin     — (control case) any login answers "You are now logged in".
  patched      — 1.1.1: isValidData filter + md5 password, generator "acute-cp 1.1.1".
ACP_DIR: install directory prefix (default "/acute-cp"; "" = web root).
"""
import hashlib
import os
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ACP_MODE", "patched")
DIR = os.environ.get("ACP_DIR", "/acute-cp")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT, email TEXT,"
           " fullname TEXT, permissions INTEGER)")
DB.execute("INSERT INTO users VALUES (1, 'admin', '5f4dcc3b5aa765d61d8327deb882cf99',"
           " 'admin@example.com', 'acute-cp creator', 1)")

GEN = "acute-cp 1.1.1" if MODE == "patched" else "acute-cp 1.0.0"
INVALID = re.compile(r"[&<>%\*\,\.\']")
FALSE_COND = re.compile(r"' or (\d+)=(\d+) ")

NAV = ("<ul>\n" + "".join(
    f'<li><a href="?p={i}" title="{t}">{t}</a></li>\n'
    for i, t in enumerate(["Manage", "Users", "Options", "Statistics", "Logout"], 1)) + "</ul>\n")

PAGE = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1" />
<meta name="generator" content="{gen}" />
<title>{title} | My Acute Website</title>
<link href="{theme}/style.css" rel="stylesheet" type="text/css" />
</head>
<body>
<div id="headercontainer"><div id="header"><h1><a href="/" title="My Acute Website">My Acute Website</a></h1></div></div>
<div class="nav-container">
<div class="topnav">
  {nav}
</div>
</div><div id="container">
<div class="content">
      <h2>{title}</h2>
		<div class="innercontent">
		{content}
        </div>
</div>
<div class="clear"></div>
</div>
<div id="footer">
  <strong>Powered by <a href="http://acutecp.rediscussed.com">Acute CP</a></strong>
</div>
</body>
</html>"""

LOGIN_FORM = ('<form name="loginform" method="post" action="?"><p><input name="username" '
              'type="text" id="username" value="username" maxlength="20"></p><p> <input '
              'name="password" type="password" id="password" value="password" maxlength="20">'
              '</p><p><input type="submit" name="Submit" value="Login"></p></form>')


def page(title, content, nav="", admin=False):
    theme = "../themes/acute-default" if admin else "themes/acute-default"
    return PAGE.format(gen=GEN, title=title, content=content, nav=nav, theme=theme)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "PHPSESSID=0123456789abcdef0123456789abcdef; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return urllib.parse.urlsplit(self.path).path

    def do_GET(self):
        p = self._path()
        if p in (DIR + "/", DIR + "/index.php"):
            self._send(200, page("Home", "Welcome to My Acute Website."))
        elif p in (DIR + "/acute-cp/", DIR + "/acute-cp/index.php"):
            self._send(200, page("Login", "Username or password field's were left blank."
                                 "You now need to login below." + LOGIN_FORM, admin=True))
        else:
            self._send(404, "<h1>Not Found</h1>")

    def _rows(self, user, pw):
        try:
            if MODE == "magicquotes":  # quotes escaped: the value stays one literal
                user, pw = user.replace("'", "''"), pw.replace("'", "''")
            q = DB.execute("SELECT id,username,password,email,fullname,permissions FROM users"
                           f" WHERE username='{user}' AND password='{pw}'")
            return len(q.fetchall())
        except sqlite3.Error:
            return -1  # broken query → die(mysql_error())

    def do_POST(self):
        p = self._path()
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if p not in (DIR + "/acute-cp/", DIR + "/acute-cp/index.php"):
            self._send(404, "<h1>Not Found</h1>")
            return
        user = form.get("username", [""])[0].lower()
        pw = form.get("password", [""])[0].lower()
        if MODE == "patched":
            if INVALID.search(user) or INVALID.search(pw):
                self._send(200, "Error")
                return
            if pw:
                pw = hashlib.md5(pw.encode()).hexdigest()
        if MODE == "vuln_dropctl":
            m = FALSE_COND.search(user)
            if m and m.group(1) != m.group(2):
                self.close_connection = True
                return
        if not user and not pw:
            self._send(200, page("Login", "Username or password field's were left blank."
                                 "You now need to login below." + LOGIN_FORM, admin=True))
            return
        rows = 1 if MODE == "anylogin" else self._rows(user, pw)
        if rows < 0:
            self._send(200, "You have an error in your SQL syntax; check the manual that "
                            "corresponds to your MySQL server version")
        elif rows == 1:
            self._send(200, page("Logged In", "You are now logged in use the admin pages to "
                                 "manage your acute website.", nav=NAV, admin=True))
        elif rows == 0 and pw:
            self._send(200, page("Log In", "Login Failed, <br />Username or Password is "
                                 "incorrect, please retry." + LOGIN_FORM, admin=True))
        else:
            self._send(200, page("Private Page", "", admin=True))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
