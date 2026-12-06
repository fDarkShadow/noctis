#!/usr/bin/env python3
"""Digital Scribe mock — login.php (CVE-2005-2987).

Vulnerable code (DigitalScribe1.4.zip, login.php):
  $query = "SELECT ID,level FROM ds_teachers where pass='$mdpass' AND user=\"$HTTP_POST_VARS[username]\"";
The first row decides: level 1 → Location: admin/admin.php, 3 → teacher/teacheradmin.php,
no row → "You have submited an incorrect login and password combination." The query
really runs, on an in-memory SQLite table (a broken query = no row).

DS_MODE:
  vuln         — Digital Scribe 1.4: user name concatenated into the query.
  vuln_dropctl — vuln, but a login whose user name holds a false N=M condition gets no
                 reply (connection closed), to exercise the control-lost branch.
  magicquotes  — the 1.4 code under magic_quotes_gpc: the double quote arrives escaped,
                 so the injection stays inside the string (only the version identifies it).
  vuln_pending — vuln, but the first account is a self-registered one awaiting activation
                 (level 5): the bypass gets "Your account has yet to be activated", no redirect.
  patched      — Digital Scribe 1.4.1: the user name is stripped to [a-zA-Z0-9]
                 (sanitize_paranoid_string), footer v.1.4.1.
DS_DIR: install directory prefix (default "/DigitalScribe"; "" = web root).
"""
import hashlib
import os
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DS_MODE", "patched")
DIR = os.environ.get("DS_DIR", "/DigitalScribe")
VER = "1.4.1" if MODE == "patched" else "1.4"

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE ds_teachers (ID INTEGER, user TEXT, pass TEXT, level TEXT)")
DB.executemany("INSERT INTO ds_teachers VALUES (?, ?, ?, ?)", [
    (1, "admin", hashlib.md5(b"Adm1nPass").hexdigest(), "5" if MODE == "vuln_pending" else "1"),
    (2, "msmith", hashlib.md5(b"s3cret").hexdigest(), "3"),
])

FALSE_COND = re.compile(r'" or (\d+)=(\d+) ')

PAGE = """
<HTML><HEAD><TITLE>Login Page</TITLE>
<LINK REL ="stylesheet" HREF="style.css" TYPE="text/css">
</head>
<BODY BGCOLOR="#ffffff" TEXT="#000000" LINK="#3333FF" ALINK="#3333FF" VLINK="#3333FF">
<A HREF=index.php>
<IMG SRC=images/logosmall.gif width=158 height=63 alt="Digital Scribe Logo" border=0></a>
<span class=title>Login</span><P>{msg}<FORM METHOD=POST ACTION=login.php>
<P><TABLE><TR><TD>
User Name:</TD><TD><INPUT TYPE=TEXT NAME=username WIDTH=20></TD></TR>
<TR><TD>Password:</TD><TD>
<INPUT TYPE=password NAME=pass1 WIDTH=20></TD></TR>
<TR><TD COLSPAN=2>
<INPUT TYPE=SUBMIT VALUE=Login NAME=submit>
<BR><A HREF=forgot.php?Submit2=1&email=>Forgot your password</A>?
<BR><A HREF=register.php>Need to register</A>?
</TD></TR></TABLE>
</FORM>
<BR><SPAN CLASS=legal>Copyright 2005 &copy; <A HREF=http://www.digital-scribe.org>Digital Scribe v.{ver}</a> - All Rights Reserved</span>
</td>
</tr></table>
</body>"""

BAD = "<P><B>You have submited an incorrect login and password combination.  Please try again.</B>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, location=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if location:
            self.send_header("Set-Cookie", "PHPSESSID=0123456789abcdef0123456789abcdef; path=/")
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return urllib.parse.urlsplit(self.path).path

    def do_GET(self):
        if self._path() == DIR + "/login.php":
            self._send(200, PAGE.format(msg="", ver=VER))
        else:
            self._send(404, "<h1>Not Found</h1>")

    def _row(self, user, pw):
        if MODE == "patched":
            user = re.sub(r"[^a-zA-Z0-9]", "", user)
        elif MODE == "magicquotes":
            # PHP turns " into \" (MySQL escape); SQLite has no backslash escape, so the
            # doubled quote "" is its equivalent: the quote stays inside the literal.
            user = user.replace('"', '""')
        md = hashlib.md5(pw.encode("latin-1")).hexdigest()
        try:
            q = DB.execute(f"SELECT ID,level FROM ds_teachers where pass='{md}' AND user=\"{user}\"")
            return q.fetchone()
        except sqlite3.Error:
            return None  # broken query → mysql_fetch_row(false)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if self._path() != DIR + "/login.php":
            self._send(404, "<h1>Not Found</h1>")
            return
        if "submit" not in form:
            self._send(200, PAGE.format(msg="", ver=VER))
            return
        user = form.get("username", [""])[0]
        pw = form.get("pass1", [""])[0]
        if MODE == "vuln_dropctl":
            m = FALSE_COND.search(user)
            if m and m.group(1) != m.group(2):
                self.close_connection = True
                return
        row = self._row(user, pw)
        if not row:
            self._send(200, PAGE.format(msg=BAD, ver=VER))
        elif row[1] in ("0", "5"):
            self._send(200, PAGE.format(msg="<P><B>Your account has yet to be activated.  Please contact the system administrator for details.</B>", ver=VER))
        elif row[1] == "1":
            self._send(302, PAGE.format(msg="", ver=VER), "admin/admin.php")
        else:
            self._send(302, PAGE.format(msg="", ver=VER), "teacher/teacheradmin.php")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
