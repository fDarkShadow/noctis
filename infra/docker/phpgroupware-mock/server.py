#!/usr/bin/env python3
"""phpGroupWare mock — login.php + index.php session check (CVE-2010-0404 / CVE-2010-0403).

Vulnerable code (phpGroupWare <= 0.9.16.015, phpgwapi/inc/):
  class.auth_sql.inc.php authenticate():
    SELECT * FROM phpgw_accounts WHERE account_lid = '$username' AND account_pwd='<md5>'
    AND account_status ='A'
  with $username = the POST "login" value before any "@";
  class.sessions_db.inc.php read_session():
    SELECT * FROM phpgw_sessions WHERE session_id='<sessionid GET/cookie>'
A failed query goes through db::halt():
  <b>Database error:</b> Invalid SQL: <query><br />
  <b>MySQL Error</b>: <errno> (<mysql_error()>)<br />      (PostgreSQL: "PostgreSQL Error")
  <br /><b>File:</b> ...<br /><b>Line:</b> ...<p><b>Session halted.</b>
A failed login redirects to login.php?cd=5; a failed session check redirects to
login.php?cd=10. 0.9.16.016 escapes every value (db_addslashes) and drops a
non-alphanumeric sessionid.

The mock emulates just enough of the database for the probes: an unbalanced quote
is a syntax error; MySQL `extractvalue(1,concat(0x7e,A*B))` is 1105 "XPATH syntax
error: '~<A*B>'" (1305 on MySQL 5.0); PostgreSQL `CAST(CHR(126)||CAST(C*D AS TEXT)
AS INTEGER)` is `invalid input syntax for integer: "~<C*D>"`; the other dialect's
function is an unknown-function error.

PGW_MODE:
  vuln          0.9.16.015, MySQL 5.1+, sql auth, db sessions.
  vuln_pgsql    0.9.16.015, PostgreSQL, sql auth, PHP sessions.
  vuln_ldap     0.9.16.015, MySQL 5.1+, LDAP auth (login not injectable), db sessions.
  vuln_mysql50  0.9.16.012, MySQL 5.0 (no extractvalue), sql auth, PHP sessions.
  magicquotes   0.9.16.015 under magic_quotes_gpc: quotes arrive escaped.
  noversion     0.9.16.015, MySQL 5.1+, sql auth, PHP sessions, login template
                without {version}.
  vuln_012      0.9.16.012, MySQL 5.1+, sql auth, PHP sessions: the login user name AND
                the passwd of a passwd_type=md5 login reach the query (CVE-2009-4414).
  vuln_012_pgsql  same on PostgreSQL.
  magic_012     0.9.16.012 under magic_quotes_gpc: quotes arrive escaped.
  patched       0.9.16.016: values escaped, sessionid sanitised.
  patched_017   0.9.16.017 under magic_quotes_gpc off.
PGW_DIR: install directory prefix (default "/phpgroupware"; "" = web root).
PGW_BARE=1: login template printing the bare version (idsociety/justweb/verdilak)
  instead of "phpGroupWare <version>".

Like the real login code, every failed login that reaches the end of
session->create() is "logged" per client address, and the 4th within the run is
refused with cd=99 (num_unsuccessful_ip, default 3); each one is also reported on
stderr ("failed login logged") so a manual run can count them. An injected query
that halts is never logged (halt() exits first).
"""
import sys
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PGW_MODE", "patched")
DIR = os.environ.get("PGW_DIR", "/phpgroupware")

VULN = MODE in ("vuln", "vuln_pgsql", "vuln_ldap", "vuln_mysql50", "noversion",
                "vuln_012", "vuln_012_pgsql")
DB = "pgsql" if MODE in ("vuln_pgsql", "vuln_012_pgsql") else "mysql"
MYSQL50 = MODE == "vuln_mysql50"
LOGIN_SQL = MODE != "vuln_ldap"
SESS_DB = MODE in ("vuln", "vuln_ldap", "patched", "patched_017")
MAGIC = MODE in ("magicquotes", "magic_012")
# 0.9.16.014+ only lets hex through as the passwd of a passwd_type=md5 login
PASSWD_RAW = MODE in ("vuln_012", "vuln_012_pgsql", "magic_012", "vuln_mysql50")
BARE = os.environ.get("PGW_BARE", "") == "1"
FAILED = {}
VERSION = {
    "vuln_mysql50": "0.9.16.012", "vuln_012": "0.9.16.012",
    "vuln_012_pgsql": "0.9.16.012", "magic_012": "0.9.16.012",
    "patched": "0.9.16.016", "patched_017": "0.9.16.017",
}.get(MODE, "0.9.16.015")

LOGIN = """<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">
<html>
<!-- BEGIN login_form -->
<head>

<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta name="AUTHOR" content="phpGroupWare http://www.phpgroupware.org" />
<meta name="description" content="phpGroupWare login screen, working environment powered by phpGroupWare" />
<meta name="keywords" content="phpGroupWare login screen, phpgroupware, groupware, groupware suite" />
<meta name="ROBOTS" content="NOINDEX, NOFOLLOW" />
<title>phpGroupWare - Login</title>
</head>

<body bgcolor="#FFFFFF">
<a href="http://www.phpgroupware.org"><img src="phpgwapi/templates/default/images/logo.gif" alt="phpGroupWare --&gt; home" title="phpGroupWare --&gt; home" border="0" /></a>
<p>&nbsp;</p>
<center></center>
<p>&nbsp;</p>
<table bgcolor="#000000" border="0" cellpadding="0" cellspacing="0" width="40%" align="center">
 <tr><td>
   <table border="0" width="100%" bgcolor="#486591" cellpadding="2" cellspacing="1">
    <tr bgcolor="#486591"><td align="left" valign="middle"><font color="#FEFEFE">&nbsp;phpGroupWare</font></td></tr>
    <tr bgcolor="#e6e6e6"><td valign="baseline">
		<form name="login" method="post" action="{d}/login.php" >
		<input type="hidden" name="passwd_type" value="text" />
			<table border="0" align="center" bgcolor="#486591" width="100%" cellpadding="0" cellspacing="0">
				<tr bgcolor="#e6e6e6"><td colspan="2" align="center">{cd}</td></tr>
				<tr bgcolor="#e6e6e6"><td align="right"><font color="#000000">username:&nbsp;</font></td>
					<td><input name="login" value="" /></td></tr>
				<tr bgcolor="#e6e6e6"><td align="right"><font color="#000000">password:&nbsp;</font></td>
					<td><input name="passwd" type="password" onchange="this.form.submit();" /></td></tr>
				<tr bgcolor="#e6e6e6"><td colspan="2" align="center"><input type="submit" value="login" name="submitit" /></td></tr>
				<tr bgcolor="#e6e6e6"><td colspan="2" align="right"><font color="#000000" size="-1">{ver}</font></td></tr>
			</table>
		</form>
    </td></tr>
   </table>
 </td></tr>
</table>
</body>
<!-- END login_form -->
</html>
"""

CD = {
    "5": '<font color="FF0000">Bad login or password</font>',
    "99": '<font color="FF0000">Blocked, too many attempts</font>',
    "10": "<font color=#FF0000>Your session could not be verified.</font>",
}

XPATH = re.compile(r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", re.I)
PGCAST = re.compile(r"CAST\(CHR\(126\)\|\|CAST\((\d+)\*(\d+) AS TEXT\) AS INTEGER\)", re.I)


def db_error(value):
    """Return (errno, message) for a query whose quoted literal received value, or None."""
    if value.count("'") % 2 == 1:
        if DB == "pgsql":
            return 1, 'ERROR:  unterminated quoted string at or near "\'"'
        return 1064, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' AND account_pwd='' at line 1"
    if "'" not in value:
        return None
    m = XPATH.search(value)
    if m:
        if DB == "pgsql":
            return 1, "ERROR:  function extractvalue(integer, text) does not exist"
        if MYSQL50:
            return 1305, "FUNCTION phpgroupware.extractvalue does not exist"
        return 1105, "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))
    m = PGCAST.search(value)
    if m:
        if DB == "pgsql":
            return 1, 'ERROR:  invalid input syntax for integer: "~%d"' % (int(m.group(1)) * int(m.group(2)))
        return 1305, "FUNCTION phpgroupware.CHR does not exist"
    return None


def halt(query, err, file_, line):
    errno, msg = err
    label = "PostgreSQL Error" if DB == "pgsql" else "MySQL Error"
    return ("<b>Database error:</b> Invalid SQL: %s<br />\n<b>%s</b>: %s (%s)<br />\n"
            "<br /><b>File:</b> %s<br /><b>Line:</b> %s<p><b>Session halted.</b>"
            % (query, label, errno, msg, file_, line))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _redirect(self, cd):
        self._send(302, "", extra={"Location": "%s/login.php?cd=%s" % (DIR, cd)})

    def _login_page(self, query):
        cd = urllib.parse.parse_qs(query).get("cd", [""])[0]
        ver = "" if MODE == "noversion" else (VERSION if BARE else "phpGroupWare " + VERSION)
        self._send(200, LOGIN.replace("{d}", DIR).replace("{ver}", ver)
                   .replace("{cd}", CD.get(cd, "&nbsp;")))

    def _route(self):
        url = urllib.parse.urlsplit(self.path)
        path = url.path
        if not path.startswith(DIR + "/"):
            return None, url
        return path[len(DIR):], url

    def do_GET(self):
        rel, url = self._route()
        if rel == "/login.php":
            return self._login_page(url.query)
        if rel in ("/index.php", "/home.php", "/about.php"):
            qs = urllib.parse.parse_qs(url.query, keep_blank_values=True)
            sid = qs.get("sessionid", [""])[0]
            if SESS_DB and sid:
                if not VULN:
                    # 0.9.16.016: reg_var(..., 'alphanumeric') drops it
                    if not re.fullmatch(r"[A-Za-z0-9]+", sid):
                        sid = ""
                elif MAGIC:
                    sid = sid.replace("'", "\\'")
                query = "SELECT * FROM phpgw_sessions WHERE session_id='%s'" % sid
                err = db_error(sid) if VULN and not MAGIC else None
                if err:
                    return self._send(200, halt(query, err,
                        "/var/www/phpgroupware/phpgwapi/inc/class.sessions_db.inc.php", 28))
            return self._redirect("10")
        if rel == "/" or rel == "":
            return self._send(302, "", extra={"Location": "%s/login.php" % DIR})
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        rel, url = self._route()
        if rel != "/login.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        # login.php: isset($_POST['passwd_type']) || $_POST['submit'] || submit_x || submit_y
        if not ("passwd_type" in form or any(form.get(k, [""])[0] for k in ("submit", "submit_x", "submit_y"))):
            return self._login_page(url.query)
        login = form.get("login", [""])[0]
        lid = login.split("@", 1)[0]
        if MAGIC:
            lid = lid.replace("'", "\\'")
        if LOGIN_SQL and VULN and not MAGIC:
            query = ("SELECT * FROM phpgw_accounts WHERE account_lid = '%s' AND "
                     "account_pwd='5f4dcc3b5aa765d61d8327deb882cf99' AND account_status ='A'" % lid)
            err = db_error(lid)
            if err:
                return self._send(200, halt(query, err,
                    "/var/www/phpgroupware/phpgwapi/inc/class.auth_sql.inc.php", 50))
        if LOGIN_SQL and form.get("passwd_type", [""])[0] == "md5" and PASSWD_RAW:
            # class.auth_sql.inc.php (<= 0.9.16.013): $_passwd = $passwd, no escaping
            pw = form.get("passwd", [""])[0]
            if MAGIC:
                pw = pw.replace("'", "\\'")
            query = ("SELECT * FROM phpgw_accounts WHERE account_lid = '%s' AND "
                     "account_pwd='%s' AND account_status ='A'" % (lid, pw))
            err = None if MAGIC else db_error(pw)
            if err:
                return self._send(200, halt(query, err,
                    "/var/www/phpgroupware/phpgwapi/inc/class.auth_sql.inc.php", 47))
        ip = self.client_address[0]
        blocked = FAILED.get(ip, 0) >= 3
        FAILED[ip] = FAILED.get(ip, 0) + 1
        sys.stderr.write("failed login logged (%d from %s)\n" % (FAILED[ip], ip))
        self._redirect("99" if blocked else "5")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
