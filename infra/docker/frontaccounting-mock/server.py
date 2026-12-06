#!/usr/bin/env python3
"""FrontAccounting mock — index.php login page + login POST (CVE-2009-4037 / CVE-2009-4046).

Vulnerable code (FrontAccounting <= 2.1.6 and 2.2 Beta, admin/db/users_db.inc):
  SELECT * FROM users WHERE user_id = '$user_id' AND password='$password'
with $user_id = the raw POST user_name_entry_field. A failed query is shown by
display_db_error() as
  <div class='err_msg'><b>DATABASE ERROR :</b> could not get validate user login for <user>
  <br>error code : <n><br>error message : <mysql_error()><br>sql that failed was : <sql>...
A query that runs but finds no row ends in login_fail(): HTTP 401 "Incorrect Password".
The fixed releases (2.1.7, 2.2 RC) pass the user name through db_escape().

The mock emulates just enough of MySQL for the probes: an unbalanced quote is a
1064 syntax error, `extractvalue(1,concat(0x7e,A*B))` is a 1105 "XPATH syntax error:
'~<A*B>'" (1305 "FUNCTION ... does not exist" on MySQL 5.0).

FA_MODE:
  vuln              2.2 Beta, user name concatenated, MySQL 5.1+.
  vuln_old          2.1.6, same code.
  vuln_mysql50      2.1.6 on MySQL 5.0 (no extractvalue()).
  magicquotes       2.2 Beta under magic_quotes_gpc: quotes arrive escaped (no injection
                    at the login, only the version identifies the release).
  magicquotes_old   2.0.7 under magic_quotes_gpc.
  patched           2.2 RC: db_escape() on the user name.
  patched_217       2.1.7: db_escape() on the user name.
  dbdown            2.2 RC whose database is unreachable: every login shows a
                    DATABASE ERROR block (error 2006), with or without a quote.
FA_DIR: install directory prefix (default "/frontaccounting"; "" = web root).
"""
import hashlib
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FA_MODE", "patched")
DIR = os.environ.get("FA_DIR", "/frontaccounting")

VERSION = {
    "vuln": "2.2 Beta", "magicquotes": "2.2 Beta",
    "vuln_old": "2.1.6", "vuln_mysql50": "2.1.6",
    "magicquotes_old": "2.0.7",
    "patched": "2.2 RC", "dbdown": "2.2 RC",
    "patched_217": "2.1.7",
}.get(MODE, "2.2 RC")

USERS = {"admin": hashlib.md5(b"Adm1nPass").hexdigest()}

LOGIN = """<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" "http://www.w3.org/TR/html4/loose.dtd">
<html dir='ltr' >
<head><title>FrontAccounting {v} - Login</title>
<meta http-equiv='Content-type' content='text/html; charset=iso-8859-1' />
<link href='./themes/default/login.css' rel='stylesheet' type='text/css'>
</head>
<body onload='defaultCompany()'>
<table class='titletext'><tr><td>FrontAccounting {v} - Login</td></tr></table>
<br><br><form method='post' action='{d}/index.php' name='loginform'>
<table class='tablestyle2'>
<tr><td align='center' colspan=2><a target='_blank' href='http://frontaccounting.com'><img src='./themes/default/images/logo_frontaccounting.png' alt='FrontAccounting' height='50' border='0' /></a></td>
</tr>
<input type='hidden' id=ui_mode name='ui_mode' value='1' />
<tr><td colspan=2 class='tableheader'>Version {v}   Build 30.09.2009 - Login</td></tr>
<tr><td class='label'>User name</td><td><input type="text" name="user_name_entry_field" size="20" maxlength="30" value=""></td></tr>
<tr><td>Password</td><td><input type='password' name='password'  value='' /></td></tr>
<tr><td>Company</td><td><select name='company_login_name'>
<option value=0 selected>Training Co.</option></select>
</td></tr>
<tr><td colspan=2 align='center'>Please login here</td></tr>
</table>
<center><input type='submit' value='&nbsp;&nbsp;Login -->&nbsp;&nbsp;' name='SubmitUser' onclick='set_fullmode();' /></center>
</form>
<table class='footer'>
<tr><td><a target='_blank' href='http://frontaccounting.com' tabindex='-1'>FrontAccounting {v} - Theme: default</a></td></tr>
<tr><td><a target='_blank' href='http://frontaccounting.com' tabindex='-1'>FrontAccounting</a></td></tr>
</table><br><br>
</body></html>
"""

FAIL = """<center><br><br><font size='5' color='red'><b>Incorrect Password<b></font><br><br><b>The user and password combination is not valid for the system.<b><br><br>If you are not an authorized user, please contact your system administrator to obtain an account to enable you to use the system.<br><a href='{d}/index.php'>Try again</a></center>"""

XPATH = re.compile(r"^(?P<pre>[^']*)' AND extractvalue\(1,concat\(0x7e,(?P<a>[0-9]+)\*(?P<b>[0-9]+)\)\) AND '1'='1$", re.I)


def db_escape(s):
    return s.replace("\\", "\\\\").replace("'", "\\'")


def run_login(user, pw_md5):
    """Return (error_code, error_message, sql) or None when the query ran."""
    if MODE in ("patched", "patched_217", "dbdown"):
        uid = db_escape(user)
    elif MODE.startswith("magicquotes"):
        uid = user.replace("\\", "\\\\").replace("'", "\\'")  # magic_quotes_gpc
    else:
        uid = user
    sql = "SELECT * FROM 0_users WHERE user_id = '%s' AND password='%s'" % (uid, pw_md5)
    if MODE == "dbdown":
        return (2006, "MySQL server has gone away", sql)
    # String literal scan: does the user value close the literal?
    if "'" not in uid.replace("\\'", ""):
        return None
    m = XPATH.match(uid)
    if m:
        if MODE == "vuln_mysql50":
            return (1305, "FUNCTION fa.extractvalue does not exist", sql)
        return (1105, "XPATH syntax error: '~%d'" % (int(m.group("a")) * int(m.group("b"))), sql)
    near = sql[sql.index(uid) + len(uid.split("'")[0]) + 1:]
    return (1064, "You have an error in your SQL syntax; check the manual that corresponds "
                  "to your MySQL server version for the right syntax to use near '%s' at line 1"
            % near[:80], sql)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "FrontAccounting=0123456789abcdef0123456789abcdef; path=/")
        self.send_header("Cache-control", "private")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return urllib.parse.urlsplit(self.path).path

    def _is_index(self):
        return self._path() in (DIR + "/", DIR + "/index.php") or (DIR == "" and self._path() == "/")

    def do_GET(self):
        if self._is_index():
            self._send(200, LOGIN.format(v=VERSION, d=DIR))
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        if not self._is_index():
            self._send(404, "<h1>Not Found</h1>")
            return
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        user = form.get("user_name_entry_field", [""])[0]
        if user == "":
            self._send(200, LOGIN.format(v=VERSION, d=DIR))
            return
        pw = hashlib.md5(form.get("password", [""])[0].encode()).hexdigest()
        err = run_login(user, pw)
        if err:
            code, msg, sql = err
            self._send(200, "<div class='err_msg'><b>DATABASE ERROR :</b> could not get validate user "
                            "login for %s<br>error code : %d<br>error message : %s<br>sql that failed "
                            "was : %s<br><br><br></div>" % (user, code, msg, sql))
            return
        if USERS.get(user) == pw:
            self._send(200, "<html><head><title>Main Menu</title></head><body>Sales</body></html>")
            return
        self._send(401, FAIL.format(d=DIR))

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
