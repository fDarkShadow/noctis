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
  vuln      catid reaches both queries raw, evaluated like MySQL: integers, "a-(b-c)"
            arithmetic, and the "<n> and 1=0 union all select c1..c7" payload (ended by a
            "-- " comment, products "a*b" evaluated). adcat has the real ~50 columns, so a
            7-column UNION fails the first query → died() (pop-up script, no footer);
            anything else unparsable → died().
  vuln_union7  as vuln, but adcat has 7 columns too: the 7-column UNION returns one
            sub-category row built from the selected values (the public exploit's case).
            admin/admin.php serves the panel overview without any login.
  patched   catid is cast to an integer (the UNION part is dropped), admin/ asks for
            HTTP Basic authentication (the .htaccess protection the install guide asks for).
  reflect   catid is echoed raw into the sub-category links of the real rows but never
            evaluated (a page that only reflects the parameter) — TN for CVE-2009-4221.
            admin/ protected as in patched.
  static    classified.php shows the Vehicles page for any catid (a site that ignores the
            parameter) — TN for the arithmetic check; admin/ protected as in patched.
  fallback  classified.php validates catid: a plain number shows that category, anything
            else the default (first) category — TN; admin/ protected as in patched.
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

SUBCATS = {2: [(1, 2, "Cars", "Used cars", 4, "", 0), (5, 2, "Bikes", "Motorbikes", 1, "", 0)],
           7: [(8, 7, "Flats", "Flats to rent", 2, "", 0)]}
CATS = {2: "Vehicles", 7: "Real Estate"}

DIED = """<script language="JavaScript">
    history.back(1);
    var winl = (screen.width - 300) / 2;
    var wint = (screen.height - 150) / 2;
    window.open("message.php?msg=Record%20NOT%20Found&msgheader=Error","Error","width=300,height=150,top="+wint+",left="+winl+",resizeable=no");
    </script>
"""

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


ARITH = re.compile(r"\s*(\d+)\s*-\s*\(\s*(\d+)\s*-\s*(\d+)\s*\)\s*")


def sql_value(catid):
    """MySQL value of a plain catid expression (None = not one)."""
    if re.fullmatch(r"\s*\d+\s*", catid):
        return int(catid)
    m = ARITH.fullmatch(catid)
    if m:
        return int(m.group(1)) - (int(m.group(2)) - int(m.group(3)))
    return None


def sql_rows(catid, union7):
    """(category name, rows of 'SELECT * FROM adsubcat where catid=<catid>');
    None = query error (died)."""
    v = sql_value(catid)
    if v is not None:
        return CATS.get(v, ""), SUBCATS.get(v, [])
    m = UNION.match(catid)
    if not m or not union7:
        return None
    cols = [evaluate(c) for c in m.group(2).split(",")]
    if len(cols) != 7 or any(c is None for c in cols):
        return None
    return cols[2], [tuple(cols)]


def int_prefix(s):
    m = re.match(r"\s*(\d+)", s)
    return int(m.group(1)) if m else 0


def cat_page(catid_raw, name, rows):
    out = [HEAD, '<table><tr><td><div class="maincatnav"><a href="classified.php" '
           'onmouseover="window.status=\'Home\'; return true;"\n'
           '        onmouseout="window.status=\'\'; return true;">Home</a> / %s\n</td></tr></table>\n' % name]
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
                                  '<a href="classified.php?choice=add&catid=&subcatid=">Add</a>\n'
                                  '<a href="classified.php?catid=2" onmouseover="window.status=\'Cars\';">Vehicles</a> (5)<br>\n'
                                  '<a href="classified.php?catid=7" onmouseover="window.status=\'Homes\';">Real Estate</a> (2)<br>\n'
                                  + FOOT)
            if MODE in ("vuln", "vuln_union7"):
                res = sql_rows(catid, MODE == "vuln_union7")
                if res is None:
                    return self._send(200, HEAD + DIED)
                return self._send(200, cat_page(catid, res[0], res[1]))
            n = int_prefix(catid)
            if MODE == "fallback":
                v = int(catid) if re.fullmatch(r"\d+", catid) else 2
                return self._send(200, cat_page(str(v), CATS.get(v, ""), SUBCATS.get(v, [])))
            if MODE == "static":
                return self._send(200, cat_page("2", CATS[2], SUBCATS[2]))
            if MODE == "reflect":
                return self._send(200, cat_page(catid, CATS.get(n, ""), SUBCATS.get(n, [])))
            return self._send(200, cat_page(str(n), CATS.get(n, ""), SUBCATS.get(n, [])))

        if rel.startswith("/admin/"):
            if MODE in ("vuln", "vuln_union7") and rel == "/admin/admin.php":
                return self._send(200, PANEL, extra={"Cache-Control": "no-cache, must-revalidate"})
            if MODE == "catchall":
                return self._send(200, PANEL)
            if MODE == "login" and rel == "/admin/admin.php":
                return self._send(200, LOGIN)
            if MODE in ("patched", "reflect", "static", "fallback"):
                return self._send(401, "<html><body><h1>401 Authorization Required</h1></body></html>",
                                  extra={"WWW-Authenticate": 'Basic realm="phpBazar Admin"'})
        return self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
