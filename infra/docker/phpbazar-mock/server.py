#!/usr/bin/env python3
"""phpBazar 2.1.1fix mock — CVE-2009-4221 (classified.php catid SQLi) and
CVE-2009-4222 (admin/admin.php served without authentication).

classified.php?catid=N runs, as in the real classified_cat_show.php:
    SELECT * FROM adcat WHERE id=$catid                       (category name)
    SELECT * FROM adsubcat where catid=$catid ORDER by id     (sub-category links)
and prints each sub-category row as
    <a href="classified.php?catid=$catid&subcatid=$db[id]">$db[name]</a>
Both tables have 7 columns here (the 7-column UNION of the public exploit), and a
failed query dies with "Record NOT Found".

PHPBAZAR_MODE:
  vuln      catid reaches both queries raw: a "<n> and 1=0 union all select c1..c7"
            payload (ended by a "-- " comment) returns one row built from the selected
            values, products "a*b" evaluated like MySQL; wrong column count → died.
            admin/admin.php serves the panel overview without any login.
  patched   catid is cast to an integer (the UNION part is dropped), admin/ asks for
            HTTP Basic authentication (the .htaccess protection the install guide asks for).
  reflect   catid is echoed raw into the sub-category links of the real rows but never
            evaluated (a page that only reflects the parameter) — TN for CVE-2009-4221.
            admin/ protected as in patched.
  catchall  classified.php as patched; every path under admin/ answers 200 with the
            panel title (front end serving one page for any path) — TN for CVE-2009-4222.
  login     classified.php as patched; admin/admin.php answers 200 with a password
            form carrying the panel title (a site that put its own login in front) — TN.
PHPBAZAR_DIR: install prefix (default "/" = web root).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus
from mocklib import serve

MODE = os.environ.get("PHPBAZAR_MODE", "patched")
DIR = os.environ.get("PHPBAZAR_DIR", "/").rstrip("/")

SUBCATS = {2: [(1, 2, "Cars", "Used cars", 4, "", 0), (5, 2, "Bikes", "Motorbikes", 1, "", 0)]}
CATS = {2: "Vehicles"}

HEAD = """<html>
<head>
<title>phpBazar</title>
<link rel="stylesheet" type="text/css" href="style.css">
</head>
<body>
<table width="100%"><tr><td valign="top">
"""
FOOT = """</td></tr></table>
 <p><div class="footer">phpBazar Ver. 2.1.1fix &copy 2001-2009 by <a href="http://www.smartisoft.com" target="_blank">SmartISoft</a></div>
</body>
</html>
"""

PANEL = """<html>
 <head>
  <title>phpBazar-AdminPanel</title>
  <link rel="stylesheet" type="text/css" href="../style.css">
 </head>
<body>
<table><tr><td class="class1">
 <a href="admin.php?action=members">Members</a> ||
 <a href="admin.php?action=cats">Categories</a> ||
 <a href="admin.php?action=logging">Logging</a> ||
 <a href="admin.php?action=badwords">Bad Words</a>
</td></tr></table>
<div class="smallleft"><br>HINT: For Administration of Ads- and Guestbook-Entries:
 <br>Login to phpBazar with Admin- or Moderator-Level & use the Administration-Functions! -></div>
</body>
</html>
"""

LOGIN = """<html>
 <head>
  <title>phpBazar-AdminPanel</title>
 </head>
<body>
<form method="post" action="admin.php">
User: <input type="text" name="user"> Password: <input type="password" name="pass">
<input type="submit" value="Login">
</form>
</body>
</html>
"""

UNION = re.compile(r"^\s*(\d+)\s+and\s+1=0\s+union\s+all\s+select\s+(.*?)\s*--(\s.*)?$", re.I | re.S)


def evaluate(col):
    col = col.strip()
    m = re.fullmatch(r"(\d+)\s*\*\s*(\d+)", col)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"\d+", col):
        return col
    return None


def sql_rows(catid):
    """Rows of 'SELECT * FROM adsubcat where catid=<catid>' (None = query error)."""
    if re.fullmatch(r"\s*\d+\s*", catid):
        return SUBCATS.get(int(catid), [])
    m = UNION.match(catid)
    if not m:
        return None
    cols = [evaluate(c) for c in m.group(2).split(",")]
    if len(cols) != 7 or any(c is None for c in cols):
        return None
    return [tuple(cols)]


def int_prefix(s):
    m = re.match(r"\s*(\d+)", s)
    return int(m.group(1)) if m else 0


def cat_page(catid_raw, rows):
    out = [HEAD, '<div class="maincatnav"><a href="classified.php">Home</a> / %s</div>\n'
           % CATS.get(int_prefix(catid_raw), "")]
    out.append('<table align="center" cellspacing="1" cellpadding="3" width="100%" border="0">\n')
    for r in rows:
        out.append('   <a href="classified.php?catid=%s&subcatid=%s" onmouseover="window.status=\'%s\';\n'
                   '\t\treturn true;" onmouseout="window.status=\'\'; return true;">%s</a> (%s)<br>\n'
                   % (catid_raw, r[0], r[3], r[2], r[4]))
    out.append("</table>\n")
    out.append(FOOT)
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _query(self, name):
        qs = self.path.split("?", 1)[1] if "?" in self.path else ""
        for part in qs.split("&"):
            k, _, v = part.partition("=")
            if k == name:
                return unquote_plus(v)
        return None

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if not path.startswith(DIR + "/"):
            return self._send(404, "Not found", "text/plain")
        rel = path[len(DIR):]

        if rel == "/classified.php":
            catid = self._query("catid")
            if not catid:
                return self._send(200, HEAD + '<div class="maincatnav">Home</div>\n'
                                  '<a href="classified.php?catid=2">Vehicles</a> (5)<br>\n' + FOOT)
            if MODE == "vuln":
                rows = sql_rows(catid)
                if rows is None:
                    return self._send(200, HEAD + "Record NOT Found")
                return self._send(200, cat_page(catid, rows))
            if MODE == "reflect":
                return self._send(200, cat_page(catid, SUBCATS.get(int_prefix(catid), [])))
            n = int_prefix(catid)
            return self._send(200, cat_page(str(n), SUBCATS.get(n, [])))

        if rel.startswith("/admin/"):
            if MODE == "vuln" and rel == "/admin/admin.php":
                return self._send(200, PANEL, extra={"Cache-Control": "no-cache, must-revalidate"})
            if MODE == "catchall":
                return self._send(200, PANEL)
            if MODE == "login" and rel == "/admin/admin.php":
                return self._send(200, LOGIN)
            if MODE in ("patched", "reflect"):
                return self._send(401, "<html><body><h1>401 Authorization Required</h1></body></html>",
                                  extra={"WWW-Authenticate": 'Basic realm="phpBazar Admin"'})
        return self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
