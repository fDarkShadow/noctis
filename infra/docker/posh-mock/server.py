#!/usr/bin/env python3
"""POSH (Portaneo Open Source Homepage) mock — CVE-2014-2211 / 2213 / 2214.

Reproduces the three unauthenticated POSH 3.2.1 sinks that 3.3.0 fixed
(sources: SourceForge posh3.2.1.tar.gz vs posh3.3.0.tar.gz):

  includes/plugins/mobile/scripts/login.php?error=<x>       (CVE-2014-2214)
      3.2.1: generate_warning('alert', lg($_GET['error']))  — raw
      3.3.0: generate_warning('alert', htmlentities(lg(...)))
  portal/addtoapplication.php?pid=<n>&rssurl=<x>            (CVE-2014-2211)
      3.2.1: getResults("SELECT id,name,url,height,format,%s,nbvariables,defvar
             FROM dir_item,dir_cat_item WHERE id=item_id AND id=%u LIMIT 0,1",
             $_GET["rssurl"], escape($_GET["pid"]))          — raw column list
      3.3.0: the rssurl value is quoted ($DB->quote)
      The module name of the row is printed as <u>name</u> and in
      $p.navigator.changeTitle("name").
  portal/scr_sendmd5.php  POST username=<email>&redirect=<url>  (CVE-2014-2213)
      3.2.1: header('location:'.$_POST["redirect"])
      3.3.0: header('location: password_missing.php?emailsent=1')

The SQL sink is real: the query is built exactly like POSH's vsprintf() and
run on an in-memory SQLite database (MySQL hex literals 0x... are turned
into string literals first, as MySQL reads them in a string context).

POSH_MODE:
  vuln     POSH 3.2.1 installed in the web root.
  subdir   POSH 3.2.1 installed under /posh/ (web root answers 404).
  patched  POSH 3.3.0 in the web root.
"""
import html
import os
import re
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("POSH_MODE", "patched")
VULN = MODE in ("vuln", "subdir")
PREFIX = "/posh" if MODE == "subdir" else ""

USERS = {"admin@posh.example": 1}

GET_RSS_INFO = ("SELECT id,name,url,height,format,%s,nbvariables,defvar "
                "FROM dir_item,dir_cat_item WHERE id=item_id AND id=%s LIMIT 0,1 ")

MOBILE_LOGIN = """
    <!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
    <html xmlns="http://www.w3.org/1999/xhtml">
    <head>
        <title>Portaneo mobile</title>
        <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
            <meta name="viewport" content="width=320">
            <link href="../styles/mobile_css.css" rel="stylesheet" type="text/css" />
    </head>
    <body><h1><img src="../images/lock.png" border="0" width="16" height="16">&nbsp;Username</h1>{warning}
    <div style="margin-left:5px;">
	<form method="post" action="scr_authentif.php">
	<p class="white"><strong>Email</strong><br /><input type="text" name="name" style="width: 180px" /></p><br />
	<p class="white"><strong>Password</strong><br /><input type="password" name="pass" style="width: 180px" /></p>
	<p><a href="../../../../portal/password_missing.php">Forgotten password</a></p><br />
	<p class="white"><input type="checkbox" name="autoim" value="autoim" checked=checked/> Remember me</p><br />
	<p><input type="submit" value="Username"/></p>
	</form>
    </div></body></html>"""

WARNING = """<div id="alert">
		<img src="../images/../../../../images/ico_alert.gif" width="16" height="16" style="vertical-align: middle;display: inline-block;">
		{txt}<a href=""></a>
		</div>"""

ADD_HEAD = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">
<head>
	<title>... Loading</title>
	<link rel="stylesheet" href="../styles/main.css?v=3.2.1" type="text/css" />
</head>
<body>
<div class="noportal">
<table cellpadding="10" cellspacing="0" border="0" width="100%"><tr><td align="left" valign="top" style="padding-top:30px">
"""


def lg(key):
    """POSH lg(): a known key is translated, anything else comes back as is."""
    return {"noPortalExisting": "To use mobile portal, you need first to connect on your web portal !"}.get(key, key)


def htmlentities(s):
    # PHP htmlentities() default (ENT_COMPAT): & < > " escaped, ' left alone.
    return html.escape(s, quote=False).replace('"', "&quot;")


def php_u(v):
    m = re.match(r"\s*([0-9]+)", v)
    return str(int(m.group(1))) if m else "0"


def mysql_to_sqlite(sql):
    # MySQL reads 0x<hex> as a string in a string context (CONCAT).
    return re.sub(r"0x([0-9a-fA-F]+)",
                  lambda m: "'" + bytes.fromhex(m.group(1)).decode("latin-1").replace("'", "''") + "'",
                  sql)


def run_rss_info(rssurl, pid):
    db = sqlite3.connect(":memory:")
    db.executescript("""
        CREATE TABLE dir_item (id INTEGER, name TEXT, url TEXT, height INTEGER,
            format TEXT, nbvariables INTEGER, defvar TEXT);
        CREATE TABLE dir_cat_item (item_id INTEGER, category_id INTEGER);
        INSERT INTO dir_item VALUES (1, 'Weather', '../modules/weather.php?', 200, 'I', 1, 'city=Paris&');
        INSERT INTO dir_item VALUES (86, 'RSS reader', '../modules/p_rss.php?', 246, 'R', 1, 'nb=5&');
        INSERT INTO dir_cat_item VALUES (1, 1);
        INSERT INTO dir_cat_item VALUES (86, 1);
    """)
    if VULN:
        col = rssurl
    else:
        col = "'" + rssurl.replace("\\", "\\\\").replace("'", "''") + "'"
    sql = GET_RSS_INFO % (col, php_u(pid))
    try:
        cur = db.execute(mysql_to_sqlite(sql))
        names = [d[0] for d in cur.description]
        row = cur.fetchone()
    except sqlite3.Error:
        return None  # mysql_query() false: warning() logs it, no row
    if row is None:
        return None
    # mysql_fetch_array: a later column with the same name wins.
    out = {}
    for n, v in zip(names, row):
        out[n] = v
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        u = urlsplit(self.path)
        if not u.path.startswith(PREFIX + "/"):
            return None, None
        return u.path[len(PREFIX):], parse_qs(u.query, keep_blank_values=True)

    def do_GET(self):
        path, q = self._route()
        if path == "/includes/plugins/mobile/scripts/login.php":
            warning = ""
            if "error" in q:
                txt = lg(q["error"][0])
                warning = WARNING.format(txt=txt if VULN else htmlentities(txt))
            return self._send(200, MOBILE_LOGIN.replace("{warning}", warning))
        if path == "/portal/addtoapplication.php":
            if "pid" in q and "rssurl" in q:
                row = run_rss_info(q["rssurl"][0], q["pid"][0])
            else:
                row = None
            if row is None:
                return self._send(200, ADD_HEAD + "<b>Missing module !</b><br /></td></tr>"
                                  "<tr><td style='height:476px' valign='top'><br />"
                                  "<a href='index.php'>Return home</a>.</td></tr>")
            name = str(row.get("name", ""))
            mid = str(row.get("id", ""))
            body = (ADD_HEAD + "<b>Do you want to add this module ? <u>"
                    + (name if mid != "86" else "") + "</u></b>\n"
                    "<div id=\"widgetcontainer\" width=\"400\"></div>\n</td></tr></table></div>\n"
                    "<script type=\"text/javascript\"><!--\n"
                    "$p.navigator.changeTitle(\"" + name + "\");\n</script>\n</body>\n</html>")
            return self._send(200, body)
        if path == "/portal/login.php":
            return self._send(200, "<html><head><title>POSH</title></head><body>"
                              "<div>Login</div><form>Email : <input name=\"username\"/>"
                              "Password : <input type=\"password\" name=\"password\"/>"
                              "<input type=\"checkbox\" name=\"autoconn\" /> Memorise</form></body></html>")
        if path in ("/", "/index.php"):
            return self._send(302, "", headers=[("Location", "portal/index.php")])
        return self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        path, _ = self._route()
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"), keep_blank_values=True)
        if path == "/portal/scr_sendmd5.php":
            if "username" not in form:
                return self._send(200, "")  # exit()
            status = 1 if form["username"][0] in USERS else 0
            if "redirect" in form:
                loc = form["redirect"][0] if VULN else "password_missing.php?emailsent=1"
                return self._send(302, "", headers=[("Location", loc)])
            return self._send(200, '<?xml version="1.0" encoding="UTF-8"?><phpscript>'
                              "<status>%d</status></phpscript>" % status,
                              ct="application/xml; charset=UTF-8")
        return self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
