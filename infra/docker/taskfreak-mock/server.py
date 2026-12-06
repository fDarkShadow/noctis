#!/usr/bin/env python3
"""TaskFreak! multi user mock — login.php (CVE-2010-1583, CVE-2010-1521), logout.php (CVE-2010-1520).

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
  patched      — 0.6.3: user names outside /^[a-zA-Z0-9._-]+$/ are rejected (still
                 vulnerable to CVE-2010-1520 / CVE-2010-1521).
  vuln_nodebug — 0.6.3 with TZN_DB_DEBUG 0: the SQL error page shows no query / message.
  vuln_noxpath — 0.6.3 on MySQL 5.0 (no EXTRACTVALUE: "FUNCTION ... does not exist").
  fixed064     — 0.6.4: password addslashes()d, logout.php tznMessage HTML-escaped.

CVE-2010-1521 (TZN_USER_PASS_MODE 4, zCheckPassword()): once the account row is loaded,
  "SELECT MD5('$password') as passHash" is run with the raw password; a failing query
  shows error.php (TZN_DB_ERROR_PAGE) with "SQL Error (select)<br /><code>" +
  htmlspecialchars(query) + "</code><br/>Error SQL #<errno>: <mysql_error>" (TZN_DB_DEBUG 2,
  the shipped default). The query runs in SQLite with MySQL-like MD5/CONCAT/EXTRACTVALUE.
CVE-2010-1520: logout.php prints $_REQUEST['tznMessage'] raw in <p class="box error">.
TASKFREAK_DIR: install directory prefix (default "/taskfreak"; "" = web root).
TASKFREAK_ADMIN: name of the first (administrator) account (default "admin").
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
V063 = ("patched", "vuln_nodebug", "vuln_noxpath")
VER = "0.6.4" if MODE == "fixed064" else "0.6.3" if MODE in V063 else "0.6.2"
REL = "2010-06-28" if MODE == "fixed064" else "2010-05-05" if MODE in V063 else "2010-02-15"
ESCAPED = MODE in ("magicquotes", "fixed064")  # password reaches SQL as one literal

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE frk_member (memberId INTEGER, username TEXT, password TEXT, enabled INTEGER)")
DB.executemany("INSERT INTO frk_member VALUES (?, ?, ?, ?)",
               [(1, os.environ.get("TASKFREAK_ADMIN", "admin"), hashlib.md5(b"Adm1nPass").hexdigest(), 1),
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

LOGOUT = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<title>TaskFreak!</title>
</head>
<body>
<div align="center">
	<div id="horiz">
        <p>&nbsp;</p>
        <p align="center"><img src="skins/redfreak/images/freak-logo.png" border="0" alt="TaskFreak!" /></p>
        {box}
        <table cellpadding="2" id="logout" align="center">
            <tr><td colspan="2">Thank you for using TaskFreak!<br />&nbsp;</td></tr>
            <tr><td colspan="2" align="center"><a href="login.php?">Login again</a></td></tr>
        </table>
	</div>
</div>
<div id="footer" class="butt">
    <a href="http://www.taskfreak.com">TaskFreak! multi user</a> v{ver} - Released on {rel} under GNU General Public License
</div>
</body>
</html>"""

ERROR_PAGE = """<html>
<head>
<title>TaskFreak! oooops</title>
</head>
<body>
<div align="center">
  <div id="horiz">
	<p>&nbsp;</p>
	<p><img src="skins/redfreak/images/freak-logo.png" border="0" alt="TaskFreak!" /></p>
    <p>Houston, there's a problem...!</p>
  <p class="error" style="text-align:center">{msg}</p>
  </div>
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
        elif self._path() == DIR + "/logout.php":
            self._logout()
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

    def _logout(self):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)
        msg = q.get("tznMessage", [""])[0]
        if MODE == "magicquotes":
            msg = msg.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
        if MODE == "fixed064":  # Tzn::getHttp($_REQUEST['tznMessage'], 'html')
            msg = html.escape(msg, quote=True)
        box = f'<p class="box error" style="text-align:center">{msg}</p>' if msg else ""
        body = LOGOUT.format(box=box, ver=VER, rel=REL)
        self._send(200, body)

    def _error_page(self, message):
        # error.php: stripslashes, then strip <script>…</script> and a few tags.
        m = re.sub(r"\\(.)", r"\1", message)
        m = re.sub(r"<script[^>]*>[^<]+</script[^>]*>", "", m, flags=re.I | re.S)
        m = re.sub(r"</?(div|span|iframe|frame|input|textarea|script|style|applet|object|embed|form)[^>]*>",
                   "", m, flags=re.I | re.S)
        self._send(200, ERROR_PAGE.format(msg=m))

    def _pass_hash(self, pw):
        """zCheckPassword() mode 4: returns (passHash, None) or (None, error page message)."""
        if ESCAPED:
            return hashlib.md5(pw.encode("latin-1", "replace")).hexdigest(), None
        qry = f"SELECT MD5('{pw}') as passHash"
        err = []

        def xv(_doc, path):
            path = "" if path is None else str(path)
            if not path.startswith("/"):
                err.append((1105, f"XPATH syntax error: '{path[:32]}'"))
                raise ValueError("xpath")
            return None

        def concat(*a):
            return "".join(x.decode("latin-1") if isinstance(x, bytes) else str(x) for x in a)

        con = sqlite3.connect(":memory:")
        con.create_function("MD5", 1, lambda x: hashlib.md5(str(x).encode()).hexdigest())
        con.create_function("CONCAT", -1, concat)
        if MODE != "vuln_noxpath":
            con.create_function("EXTRACTVALUE", 2, xv)
        # MySQL hex literals (0x7e) are strings: X'7e' in SQLite.
        lite = re.sub(r"\b0x([0-9a-fA-F]+)\b",
                      lambda m: "X'" + m.group(1).zfill(len(m.group(1)) + len(m.group(1)) % 2) + "'", qry)
        try:
            row = con.execute(lite).fetchone()
            return (row[0] if row else None), None
        except sqlite3.Error as e:
            if err:
                no, text = err[0]
            elif "no such function" in str(e).lower():
                fn = str(e).split(":")[-1].strip().upper()
                no, text = 1305, f"FUNCTION tasks.{fn} does not exist"
            else:
                near = qry[qry.index("'") + 1:][:80] if "'" in qry else qry
                no, text = 1064, ("You have an error in your SQL syntax; check the manual that "
                                  "corresponds to your MySQL server version for the right syntax "
                                  f"to use near '{near}' at line 1")
            msg = "SQL Error (select)<br />"
            if MODE != "vuln_nodebug":
                msg += f"<code>{html.escape(qry, quote=True).replace('&#x27;', '&#039;')}</code><br/>Error SQL #{no}: {text}"
            return None, msg
        finally:
            con.close()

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
        if MODE in V063 + ("fixed064",) and not NAME_OK.match(user):
            self._page("Username shouldn't contain any special characters or spaces", user)
            return
        row = self._load(user)
        if row is None:
            self._page("username not found", user)
            return
        stored = row[2]
        if not stored and not pw:
            self._send(302, "", extra=(("Location", "index.php?PHPSESSID=0123456789abcdef0123456789abcdef"),))
            return
        hashed, err = self._pass_hash(pw)
        if err is not None:
            self._error_page(err)
            return
        if hashed == stored:
            self._send(302, "", extra=(("Location", "index.php?PHPSESSID=0123456789abcdef0123456789abcdef"),))
            return
        self._page("Wrong password", user)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
