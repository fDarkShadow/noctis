#!/usr/bin/env python3
"""AV Arcade 3 mock — front page, admin panel and admin/stats.php.

Vulnerable code (EDB-14494, the 3.0 source is not public any more): the login
cookies ava_username / ava_code are concatenated into
  SELECT * FROM ava_users WHERE username='$user' AND password='$code'               (front end)
  SELECT * FROM ava_users WHERE username='$user' AND password='$code' AND admin='1' (admin/)
A cookie that matches no row stops the front page early with a short "invalid
login" page and makes the admin panel answer "Not admin"; no cookie at all gives
the guest front page and the admin login form. This mirrors the later AV Arcade
5.x code (includes/core.php getUser(), admin/secure.php), which keeps the same
flow but strips every non-alphanumeric character from ava_code first.
The queries really run, on an in-memory SQLite table (a broken query = no row).
Cookies are decoded like PHP < 7.4.5 does (urldecode: "+" becomes a space).

AVA_MODE:
  vuln         — cookies concatenated into the queries, version 3.0.
  vuln_dropctl — vuln, but an admin request whose ava_code holds a false 'A'='B'
                 condition gets no reply (connection closed): control-lost branch.
  frontonly    — vuln, but admin/ is not deployed (404): front-end login branch.
  magicquotes  — the vulnerable 3.0 code under magic_quotes_gpc: quotes in the cookies
                 arrive escaped, the injection cannot leave the string (version only).
  anyadmin     — (control case) the admin panel opens for any cookie (the front end
                 stays vulnerable, so the front-page branch reports it).
  patched      — AV Arcade 5.7.2: ava_code reduced to [a-zA-Z0-9,] before the query.
AVA_DIR: install directory prefix (default "/avarcade"; "" = web root).
"""
import os
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AVA_MODE", "patched")
DIR = os.environ.get("AVA_DIR", "/avarcade")
VERSION = "5.7.2" if MODE == "patched" else "3.0"

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE ava_users (id INTEGER, username TEXT, password TEXT, admin TEXT)")
DB.executemany("INSERT INTO ava_users VALUES (?, ?, ?, ?)", [
    (1, "admin", "5f4dcc3b5aa765d61d8327deb882cf99", "1"),
    (2, "player", "e10adc3949ba59abbe56e20f883e", "0"),
])

FALSE_COND = re.compile(r"' or '([^']*)'='([^']*)$")

FOOTER = ('<div id="footer">Powered by <a href="http://www.avscripts.net/avarcade/">AV Arcade</a>'
          ' - Copyright &copy; 2010 <a href="http://www.avscripts.net">AV Scripts</a></div>')

FRONT = """<html><head><title>My Arcade - Free Online Games</title></head>
<body><div id="header"><h1>My Arcade</h1>{who}</div>
<div id="games"><h2>Newest games</h2><ul><li><a href="index.php?task=view&amp;id=12">Space Blaster</a></li>
<li><a href="index.php?task=view&amp;id=7">Puzzle Drop</a></li></ul></div>
""" + FOOTER + "</body></html>"

GUEST = '<div class="login"><a href="index.php?task=login">Login</a> | <a href="index.php?task=register">Register</a></div>'
MEMBER = '<div class="login">Welcome back {name} | <a href="login.php?action=logout">Logout</a></div>'

INVALID = """<html><head><title>My Arcade</title></head>
<body><div class="information">Invalid login: please <a href="login.php?action=logout">logout</a> and login again.</div></body></html>"""

ADMIN_LOGIN = """<html><head><title>AV Arcade Admin</title></head><body>
<div class="box"><form action="../login.php?admin=1" method="post">
Username <input class="form_textbox" type="text" name="username"><br>
Password <input class="form_textbox" type="password" name="password"><br>
<input class="button" type="submit" value="Login"></form></div>
<div class="footer">Powered by <a href="http://www.avscripts.net">AV Arcade</a></div></body></html>"""

ADMIN_PANEL = """<html><head><title>Admin Home - AV Arcade</title></head><body>
<ul id="sddm"><li><a href="?">Home</a></li><li><a href="?task=manage_games">Games</a></li>
<li><a href="?task=manage_users">Users</a></li><li><a href="?task=settings">Settings</a></li>
<li><a href="../login.php?action=logout">Logout</a></li></ul>
<div class="content"><h2>Welcome to the admin panel</h2><p>Games: 2 | Users: 2</p></div>
<div class="bottom">AV Arcade {ver} - Copyright 2010 AV Scripts</div></body></html>"""

STATS = """<html><head><title>AV Arcade - Stats</title></head><body>
<table class="stats"><tr><td>Script</td><td><b>AV Arcade</b></td></tr>
<tr><td>Version</td><td><b> {ver}</b></td></tr>
<tr><td>Games</td><td><b> 2</b></td></tr></table></body></html>"""


def php_cookies(header):
    """PHP < 7.4.5 cookie parsing: split on ';', first '=' only, urldecode values."""
    out = {}
    for part in (header or "").split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        if k and k not in out:
            out[k] = urllib.parse.unquote_plus(v.strip())
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _rows(self, user, code, admin):
        if MODE == "magicquotes":  # quotes escaped: each value stays one literal
            user, code = user.replace("'", "''"), code.replace("'", "''")
        if MODE == "patched":
            code = re.sub(r"[^a-z,A-Z,0-9]", "", code)
            user = user.replace("'", "''")
        sql = f"SELECT * FROM ava_users WHERE username='{user}' AND password='{code}'"
        if admin:
            sql += " AND admin='1'"
        try:
            return DB.execute(sql).fetchall()
        except sqlite3.Error:
            return []  # broken query → mysql_num_rows(false)

    def do_GET(self):
        p = urllib.parse.urlsplit(self.path).path
        ck = php_cookies(self.headers.get("Cookie"))
        logged = "ava_username" in ck
        user, code = ck.get("ava_username", ""), ck.get("ava_code", "")

        if p in (DIR + "/", DIR + "/index.php"):
            if not logged:
                self._send(200, FRONT.format(who=GUEST))
                return
            rows = self._rows(user, code, False)
            if rows:
                self._send(200, FRONT.format(who=MEMBER.format(name=rows[0][1])))
            else:
                self._send(200, INVALID)
            return

        if MODE == "frontonly" and p.startswith(DIR + "/admin/"):
            self._send(404, "<h1>Not Found</h1>")
            return

        if p == DIR + "/admin/stats.php":
            self._send(200, STATS.format(ver=VERSION))
            return

        if p in (DIR + "/admin/", DIR + "/admin/index.php"):
            if not logged:
                self._send(200, ADMIN_LOGIN)
                return
            if MODE == "vuln_dropctl":
                m = FALSE_COND.search(code)
                if m and m.group(1) != m.group(2):
                    self.close_connection = True
                    return
            if MODE == "anyadmin" or self._rows(user, code, True):
                self._send(200, ADMIN_PANEL.format(ver=VERSION))
            else:
                self._send(200, "Not admin")
            return

        self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
