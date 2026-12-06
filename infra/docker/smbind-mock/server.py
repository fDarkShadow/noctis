#!/usr/bin/env python3
"""Simple Management for BIND (smbind) mock — src/main.php login.

Reconstructed from the smbind 0.4.7 / 0.4.8 releases (SourceForge project "smbind").
php/src/include.php, included by every page:
  - 0.4.7: filter("alphanum", ...) is ereg("([A-Za-z0-9])") — unanchored, so any
    user name holding one letter or digit passes; it is then concatenated into
      SELECT ID FROM users WHERE username = '<user>' AND password = '<md5(pass)>'
    and a returned row opens the session: the page shows the menu ("Change password",
    "Commit changes", "Log out") and "Welcome, <user>.".
  - 0.4.8 (fix for SF bug #3055095 "Sql injection on login"): the regex is anchored,
    ^[A-Za-z0-9._-]*$, and anything else dies with "Username and password must contain
    only letters and numbers.".
Without a session the page is the login form (no menu). The footer shows
"Simple Management for BIND, v<version>". The query really runs, on in-memory SQLite.

SMBIND_MODE:
  vuln         — 0.4.7 behaviour.
  vuln_dropctl — vuln, but a login whose user name holds a false N=M condition gets no
                 reply (connection closed): exercises the control-lost branch.
  magicquotes  — 0.4.7 under magic_quotes_gpc: quotes arrive escaped, the injection
                 cannot leave the string literal; only the version shows the release.
  patched      — 0.4.8 behaviour.
  backport     — (clean case) 0.4.8's anchored filter backported onto 0.4.7: the footer
                 still says v0.4.7.
SMBIND_DIR: install directory prefix (default "/smbind"; "" = web root).
"""
import hashlib
import os
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SMBIND_MODE", "patched")
DIR = os.environ.get("SMBIND_DIR", "/smbind")
VERSION = "0.4.8" if MODE == "patched" else "0.4.7"

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT, admin TEXT)")
DB.execute("INSERT INTO users VALUES (1, 'admin', ?, 'yes')",
           (hashlib.md5(b"Adm1nPass").hexdigest(),))

FALSE_COND = re.compile(r"' or (\d+)=(\d+)")

PAGE = """<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2//EN">
<html><head><title>smbind - {title}</title></head>
<BODY ONLOAD="document.login.username.focus()" BACKGROUND="../images/background.gif">
<TABLE CELLPADDING=0 CELLSPACING=0 BORDER=0 WIDTH=774><TR VALIGN="top"><TD WIDTH=87>
{menu}</TD><TD>{content}</TD></TR></TABLE>
  <TABLE BORDER=0 CELLSPACING=0 CELLPADDING=0 WIDTH=774>
   <TR VALIGN="top" ALIGN="left">
        <TD WIDTH=774 HEIGHT =26 ALIGN="right" VALIGN="top" style="background-image:url(../images/bottombar.gif)"><FONT FACE="Arial,Helvetica" SIZE="-1" COLOR="white">Simple Management for BIND, v{ver}</FONT></TD>
   </TR>
  </TABLE>
</BODY>
</HTML>
"""

LOGIN = """<form method="post" name="login" action="">
<table align="center"><tr><td><table align="center">
<tr><td align="right"><strong>Username:</strong></td><td align="left"><input type="text" name="username"></td></tr>
<tr><td align="right" width="30%"><strong>Password:</strong></td><td align="left"><input type="password" name="password"></td></tr>
</table></td></tr>
<tr><td><center><input type="submit" name="Submit" value="Login"></center></td></tr>
</table></form>"""

MENU_ITEMS = [("Main", None), ("Zones", "zonelist.php"), ("Users", "userlist.php"),
              ("Change password", "chpass.php"),
              ('<FONT COLOR="#FF0000">Commit changes</FONT>', "commit.php"),
              ("Options", "options.php"), ("Log out", "logout.php")]


def menu():
    out = []
    for title, link in MENU_ITEMS:
        inner = title if link is None else f'<A CLASS="class" HREF="./{link}">{title}</A>'
        out.append(f'\t<P><B><FONT SIZE="-1" FACE="Arial,Helvetica">\n\t{inner}\n\t</FONT></B></P>')
    return "\n".join(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "PHPSESSID=0123456789abcdef0123456789abcdef; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return urllib.parse.urlsplit(self.path).path

    def _login_page(self):
        self._send(200, PAGE.format(title="Login", menu="", content=LOGIN, ver=VERSION))

    def do_GET(self):
        p = self._path()
        if p in (DIR + "/src/main.php", DIR + "/src/", DIR + "/src/index.php"):
            self._login_page()
        elif p in (DIR + "/", DIR + "/index.php"):
            self.send_response(302)
            self.send_header("Location", "src/main.php")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send(404, "<h1>Not Found</h1>")

    def _rows(self, user, pw):
        if MODE == "magicquotes":  # magic_quotes_gpc: the value stays one literal
            user = user.replace("'", "''")
        digest = hashlib.md5(pw.encode("latin-1", "replace")).hexdigest()
        try:
            q = DB.execute(f"SELECT ID FROM users WHERE username = '{user}' "
                           f"AND password = '{digest}'")
            return len(q.fetchall())
        except sqlite3.Error:
            return 0

    def do_POST(self):
        p = self._path()
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"),
                                     keep_blank_values=True)
        if p != DIR + "/src/main.php":
            self._send(404, "<h1>Not Found</h1>")
            return
        if "username" not in form or "password" not in form:
            self._login_page()
            return
        user, pw = form["username"][0], form["password"][0]
        if MODE in ("patched", "backport"):
            ok = all(re.fullmatch(r"[A-Za-z0-9._-]*", v) for v in (user, pw))
        else:
            ok = all(re.search(r"[A-Za-z0-9]", v) or v == "" for v in (user, pw))
        if not ok:
            self._send(200, "Username and password must contain only letters and numbers.")
            return
        if MODE == "vuln_dropctl":
            m = FALSE_COND.search(user)
            if m and m.group(1) != m.group(2):
                self.close_connection = True
                return
        if self._rows(user, pw) == 0:
            self._login_page()
            return
        content = (f'<font face="Arial,Helvetica" size="-1">\n<strong>Welcome, {user}.</strong>\n'
                   ' (<u>administrator</u>)<br><br>\nDNS Services are <b>started</b>.\n'
                   'You maintain <strong>0</strong> zones.<br><br>\n</font>')
        self._send(200, PAGE.format(title="Main", menu=menu(), content=content, ver=VERSION))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
