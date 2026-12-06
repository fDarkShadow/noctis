#!/usr/bin/env python3
"""TaskFreak! multi user mock — login.php (CVE-2010-1583).

Vulnerable code (0.5.7 / 0.6.2, Tirzen framework 1.5):
  TznUser::login() → loadByKey('username', $username)
  → "SELECT frk_member.* FROM frk_member WHERE frk_member.username = '$value'"
The first row is loaded and its password checked (TZN_USER_PASS_MODE 4: MD5, an empty
stored password accepts an empty one). Failure prints
  <p class="box error" ...>Login Failed: <reason></p>
with "username not found" (no row) or "Wrong password" (row loaded, bad password);
success redirects to index.php?PHPSESSID=… (TZN_TRANS_ID).
The query really runs, on an in-memory SQLite table (a broken query = no row).

TASKFREAK_MODE:
  vuln         — 0.6.2: user name concatenated into the query.
  vuln_dropctl — vuln, but a login whose user name holds a false 'A'='B' condition gets
                 no reply (connection closed), to exercise the control-lost branch.
  magicquotes  — 0.6.2 under magic_quotes_gpc: quotes arrive escaped, the injection
                 cannot break out of the string (only the version identifies it).
  patched      — 0.6.3: user names outside /^[a-zA-Z0-9._-]+$/ are rejected.
TASKFREAK_DIR: install directory prefix (default "/taskfreak"; "" = web root).
"""
import hashlib
import html
import os
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TASKFREAK_MODE", "patched")
DIR = os.environ.get("TASKFREAK_DIR", "/taskfreak")
VER = "0.6.3" if MODE == "patched" else "0.6.2"
REL = "2010-05-05" if MODE == "patched" else "2010-02-15"

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE frk_member (memberId INTEGER, username TEXT, password TEXT, enabled INTEGER)")
DB.executemany("INSERT INTO frk_member VALUES (?, ?, ?, ?)",
               [(1, "admin", hashlib.md5(b"Adm1nPass").hexdigest(), 1),
                (2, "jdoe", hashlib.md5(b"s3cret").hexdigest(), 1)])

FALSE_COND = re.compile(r"' or '([^']*)'='([^']*)$")
NAME_OK = re.compile(r"^[a-zA-Z0-9._-]+$")

PAGE = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<title>TaskFreak!</title>
<link rel="stylesheet" type="text/css" href="skins/redfreak/css/freak.css" />
</head>
<body>
<div align="center">
  <div id="horiz">
	<p>&nbsp;</p>
	<p align="center"><img src="skins/redfreak/images/freak-logo.png" border="0" alt="TaskFreak!" /></p>
  {err}
	<form action="login.php" method="post">
        <table cellpadding="3" cellspacing="0" border="0" align="center">
            <tr><th>Username:</th><td><input type="text" name="username" value="{user}" style="width:130px" /></td></tr>
            <tr><th>Password:</th><td><input type="password" name="password" value="" style="width:130px" /></td></tr>
            <tr><td>&nbsp;</td><td><input type="submit" name="login" value="Login" /></td></tr>
        </table>
	</form>
	<p>&nbsp;</p>
  </div>
</div>
</div>
<div id="footer" class="butt">
    <a href="http://www.taskfreak.com">TaskFreak! multi user</a> v{ver} - Released on {rel} under GNU General Public License
</div>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "PHPSESSID=0123456789abcdef0123456789abcdef; path=/")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return urllib.parse.urlsplit(self.path).path

    def _page(self, err="", user=""):
        box = f'<p class="box error" style="text-align:center">Login Failed: {err}</p>' if err else ""
        self._send(200, PAGE.format(err=box, user=html.escape(user, quote=True), ver=VER, rel=REL))

    def do_GET(self):
        if self._path() == DIR + "/login.php":
            self._page()
        else:
            self._send(404, "<h1>Not Found</h1>")

    def _load(self, user):
        if MODE == "magicquotes":  # quotes escaped: the value stays one literal
            user = user.replace("'", "''")
        try:
            return DB.execute(
                f"SELECT frk_member.* FROM frk_member WHERE frk_member.username = '{user}'").fetchone()
        except sqlite3.Error:
            return None  # broken query → no row

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if self._path() != DIR + "/login.php":
            self._send(404, "<h1>Not Found</h1>")
            return
        user = form.get("username", [""])[0]
        pw = form.get("password", [""])[0]
        if MODE == "vuln_dropctl":
            m = FALSE_COND.search(user)
            if m and m.group(1) != m.group(2):
                self.close_connection = True
                return
        if user == "":
            self._page("Please enter your user name", user)
            return
        if MODE == "patched" and not NAME_OK.match(user):
            self._page("Username shouldn't contain any special characters or spaces", user)
            return
        row = self._load(user)
        if row is None:
            self._page("username not found", user)
            return
        stored = row[2]
        if (not stored and not pw) or hashlib.md5(pw.encode()).hexdigest() == stored:
            self._send(302, "", extra=(("Location", "index.php?PHPSESSID=0123456789abcdef0123456789abcdef"),))
            return
        self._page("Wrong password", user)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
