#!/usr/bin/env python3
"""Sphider admin mock — admin/admin.php 'site_id' SQL injection (CVE-2014-5082).

Sphider 1.3.x (1.3.6 is the last release, never fixed upstream):
  * admin/auth.php (included first by admin.php) holds the hardcoded account
    $admin = "admin", $admin_pw = "admin" and calls session_start(). A POST
    carrying user and pass logs in when they match, then sends
    "Location: admin.php"; up to 1.3.5 it does NOT exit, so admin.php goes on
    with the other POST fields (auth bypass). 1.3.6 exits there (empty 302).
    Without a valid session it prints the "Sphider Admin Login" form and exits.
  * admin.php takes $_POST when it is not empty, else $_GET (getHttpVars()),
    and f=20 runs siteScreen($site_id):
      SELECT site_id, url, title, short_desc, indexdate from sites
        where site_id=<site_id>
    echoing mysql_error() and printing the row's url / title.

The SQL engine is emulated: only these site_id forms are evaluated
  <digits>                                                   normal row
  extractvalue(1,concat(0x7e,(SELECT <a>*<b>)))               XPath error
  0 UNION SELECT 1,CONCAT(0x<hex>,<a>*<b>,0x<hex>),3,4,NULL   url = row value
anything else is a MySQL syntax error quoting the rest of the query.

Modes (SPHIDER_MODE):
  vuln      Sphider 1.3.5: login-post bypass + injection, default admin/admin.
  vuln136   Sphider 1.3.6: exit after the login redirect; injection reachable
            only with an administrator session (default admin/admin works).
  mysql50   as vuln136, on a database without EXTRACTVALUE (MySQL 5.0).
  patched   no fixed Sphider release exists: this is a hypothetical local fix
            (site_id cast to an integer with intval()); default admin/admin is
            still accepted, so the authenticated path is exercised.
  locked    1.3.6 with the administrator password changed (SPHIDER_PASSWORD,
            default "Ch4nged-Pw"): injection reachable only with that password.
  reflect   honeypot: Sphider-looking pages that accept any login and print
            the raw site_id and a fake XPath error quoting it, evaluating nothing.
SPHIDER_DIR (default "") is the install directory, e.g. "/sphider".
SPHIDER_EXTRA_COOKIE (e.g. "SERVERID=web1") adds a front-end cookie after the
session cookie. Like PHP without session.use_strict_mode, an unknown session
id sent by the client is adopted rather than replaced.
"""
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("SPHIDER_MODE", "patched")
BASE = os.environ.get("SPHIDER_DIR", "").rstrip("/")
EXTRA_COOKIE = os.environ.get("SPHIDER_EXTRA_COOKIE", "")
PASSWORD = os.environ.get("SPHIDER_PASSWORD", "Ch4nged-Pw") if MODE == "locked" else "admin"

SESSIONS = {}  # sid -> logged in

LOGIN_PAGE = """	<html>
	<head>
	<title>Sphider Admin Login</title>
		<LINK REL=STYLESHEET HREF="admin.css" TYPE="text/css">
	</head>

	<body>
	<center>
	<br><br>

	<fieldset style="width:30%;"><legend><b>Sphider Admin Login</b></legend>
	<form action="auth.php" method="post">

	<table>
	<tr><td>Username</td><td><input type="text" name="user"></td></tr>
	<tr><td>Password</td><td><input type="password" name="pass"></td></tr>
	<tr><td></td><td><input type="submit" value="Log in" id="submit"></td>
	</tr></table>
	</form>
	</fieldset>
	</center>
	</body>
	</html>
"""

ADMIN_HEAD = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=ISO-8859-1">
<title>Sphider administrator tools</title>
<link rel="stylesheet" href="admin.css" type="text/css" />
</head>
<body>
<div id="admin">
	<div id="tabs">
		<ul>
		<li><a href="admin.php?f=2" id="selected">Sites</a></li>
		<li><a href="admin.php?f=categories" id="default">Categories</a></li>
		<li><a href="admin.php?f=index" id="default">Index</a></li>
		</ul>
	</div>
	<div id="main">
"""
ADMIN_FOOT = """	</div>
</div>
</body>
</html>
"""

SITES = {1: ("http://www.example.com/", "Example site", "2014-07-01")}

XPATH_RE = re.compile(r"^extractvalue\(1,concat\(0x7e,\(select (\d{1,9})\*(\d{1,9})\)\)\)$", re.I)
UNION_RE = re.compile(
    r"^0 union select 1,concat\(0x([0-9a-f]+),(\d{1,9})\*(\d{1,9}),0x([0-9a-f]+)\),3,4,null$", re.I)


def site_screen(site_id):
    """Return (mysql_error, row) like siteScreen()."""
    if MODE == "patched":
        m = re.match(r"\s*[+-]?\d+", site_id)  # intval()
        site_id = str(int(m.group(0))) if m else "0"
    if re.fullmatch(r"\d+", site_id):
        s = SITES.get(int(site_id))
        return "", (site_id, s[0], s[1], s[2]) if s else None
    m = XPATH_RE.match(site_id)
    if m:
        if MODE == "mysql50":
            return "FUNCTION sphider.extractvalue does not exist", None
        return "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2))), None
    m = UNION_RE.match(site_id)
    if m:
        val = bytes.fromhex(m.group(1)).decode("latin-1") + str(int(m.group(2)) * int(m.group(3))) + \
            bytes.fromhex(m.group(4)).decode("latin-1")
        return "", ("1", val, "3", None)
    near = site_id.split(" ", 1)[1] if " " in site_id else site_id
    return ("You have an error in your SQL syntax; check the manual that corresponds to your MySQL "
            "server version for the right syntax to use near '%s' at line 1" % near[:80]), None


def site_page(err, row):
    url, title, indexdate = (row[1], row[2], row[3]) if row else ("", "", None)
    status = indexdate if indexdate else '<font color="red">Not indexed</font>'
    return err + """
		<div id="submenu">
		</div>
			<br/>
		<center>
		<div style="width:755px;">
			<table  cellpadding="5" cellspacing="1" width="640">
			  <tr >
				<td class="grey" valign="top" width="20%%" align="left">URL:</td>
				<td class="white" align="left"><a href="%s">%s</a></td>
			  </tr>
			<tr>
				<td class="grey" valign="top" align="left">Title:</td>
				<td class="white" align="left"><b>%s</b></td>
			</tr>
			  <tr>
				<td class="grey" valign="top" align="left">Last indexed:</td>
				<td class="white"  align="left">%s</td>
			  </tr>
			</table>
		</div>
		</center>
""" % (url, url, title, status)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, method):
        parts = urlsplit(self.path)
        path = parts.path
        if not path.startswith(BASE + "/admin/"):
            return self._send(404, "<h1>Not Found</h1>")
        page = path[len(BASE + "/admin/"):]
        if page not in ("admin.php", "auth.php"):
            return self._send(404, "<h1>Not Found</h1>")

        post = {}
        if method == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            post = dict(parse_qsl(self.rfile.read(n).decode("latin-1"), keep_blank_values=True))
        params = post if post else dict(parse_qsl(parts.query, keep_blank_values=True))

        # session_start()
        hdrs = []
        sid = None
        m = re.search(r"PHPSESSID=([A-Za-z0-9,-]+)", self.headers.get("Cookie") or "")
        if m:
            sid = m.group(1)
            SESSIONS.setdefault(sid, False)
        else:
            sid = secrets.token_hex(13)
            SESSIONS[sid] = False
            hdrs.append(("Set-Cookie", "PHPSESSID=%s; path=/" % sid))
            hdrs += [("Expires", "Thu, 19 Nov 1981 08:52:00 GMT"),
                     ("Cache-Control", "no-store, no-cache, must-revalidate, post-check=0, pre-check=0")]
        if EXTRA_COOKIE:
            hdrs.append(("Set-Cookie", EXTRA_COOKIE + "; path=/"))

        status = 200
        if "user" in post and "pass" in post:
            if MODE == "reflect" or (post["user"] == "admin" and post["pass"] == PASSWORD):
                SESSIONS[sid] = True
            hdrs.append(("Location", "admin.php"))
            status = 302
            if MODE != "vuln":
                return self._send(302, "", hdrs)  # 1.3.6: exit()
        elif not SESSIONS.get(sid):
            return self._send(200, LOGIN_PAGE, hdrs)

        if page == "auth.php":
            return self._send(status, "", hdrs)

        f = params.get("f", "2")
        if f == "20":
            site_id = params.get("site_id", "")
            if MODE == "reflect":
                body = "XPATH syntax error: '%s'<br>URL: <a href=\"%s\">%s</a>" % (site_id, site_id, site_id)
            else:
                body = site_page(*site_screen(site_id))
        else:
            body = "<center><b>Sites</b></center>\n<table><tr><td><a href=admin.php?f=20&site_id=1>%s</a></td></tr></table>\n" % SITES[1][1]
        return self._send(status, ADMIN_HEAD + body + ADMIN_FOOT, hdrs)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
