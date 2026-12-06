#!/usr/bin/env python3
"""PhotoPost PHP (All Enthusiast, PHP + MySQL) mock — CVE-2005-0273 / CVE-2005-0274.

showgallery.php (PhotoPost < 4.86) splices two parameters into MySQL queries:
    cat     unquoted:  SELECT id,catname,description,photos,posts,lastphoto,... FROM
                       pp_categories WHERE id=<cat>
    ppuser  quoted:    SELECT id,user,userid,cat,title,bigimage,views,approved FROM
                       pp_photos WHERE userid='<ppuser>' ...
and, when a query fails, prints "MySQL error reported!" with the script name,
the raw query and the MySQL error (the raw query is also the advisory's XSS).
The si (search) and page parameters are printed back raw in the gallery page.

PHOTOPOST_MODE:
  vuln      values spliced raw, MySQL >= 5.1: a constant EXTRACTVALUE fails with
            "XPATH syntax error: '~<value>'", a stray quote gives the MySQL
            syntax error quoting what follows it; si/page echoed raw.
  vuln_old  same, MySQL 5.0: no EXTRACTVALUE ("FUNCTION ... does not exist").
  patched   4.86: cat/ppuser cast to integers, si/page HTML-escaped.
  echo      a catch-all 200 page carrying the PhotoPost footer and echoing the
            decoded URL raw (any script, absent ones included) — no injection.
  generic   not PhotoPost: another PHP gallery with the same showgallery.php
            SQL injection and raw echo, its own tables, no PhotoPost branding.
PHOTOPOST_DIR: install dir (default "" = web root; e.g. /photopost).
PHOTOPOST_FIXED: comma list of parameters (cat, ppuser, si, page) that behave as
  patched in vuln modes — to exercise one vector at a time.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("PHOTOPOST_MODE", "patched")
BASE = os.environ.get("PHOTOPOST_DIR", "")
FIXED = {x.strip() for x in os.environ.get("PHOTOPOST_FIXED", "").lower().split(",") if x.strip()}

FOOTER = ('Powered by: <a target="_blank" href="http://www.photopost.com">PhotoPost</a> '
          'PHP %s<br />Copyright &copy; 2004 All Enthusiast, Inc.')
PAGE = """<html><head><title>{title} - Photo Gallery</title></head>
<body>
<div id="content">{content}</div>
<div class="footer">{footer}</div>
</body></html>
"""
GENERIC_PAGE = """<html><head><title>Gallery</title></head>
<body><div>{content}</div></body></html>
"""

MYSQL_SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds "
                "to your MySQL server version for the right syntax to use near '%s' at line 1")
XV = re.compile(r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", re.I)

CAT_Q = ("SELECT id,catname,description,photos,posts,lastphoto,lastpost,parent,catorder "
         "FROM pp_categories WHERE id=")
USER_Q = ("SELECT id,user,userid,cat,title,bigimage,views,approved FROM pp_photos "
          "WHERE userid='%s' AND approved=1 ORDER BY date DESC")
GENERIC_CAT_Q = "SELECT * FROM gal_albums WHERE album_id="
GENERIC_USER_Q = "SELECT * FROM gal_images WHERE owner='%s'"


def footer():
    return FOOTER % ("4.86" if MODE == "patched" else "4.8.1")


def xv_error(m):
    if MODE == "vuln_old":
        return "FUNCTION photopost.extractvalue does not exist"
    return "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))


def run_numeric(value):
    """MySQL on  WHERE id=<value>."""
    if re.fullmatch(r"\d+", value):
        return None
    m = XV.search(value)
    if m and re.fullmatch(r"\d+ AND extractvalue\(1,concat\(0x7e,\d+\*\d+\)\)", value, re.I):
        return xv_error(m)
    if "'" in value:
        return MYSQL_SYNTAX % value[value.index("'"):][:80]
    return MYSQL_SYNTAX % value[:80]


def run_quoted(value):
    """MySQL on  WHERE userid='<value>' AND approved=1 ..."""
    if "'" not in value:
        return None
    m = XV.search(value)
    if m and re.fullmatch(r"[^']*' AND extractvalue\(1,concat\(0x7e,\d+\*\d+\)\) AND '1'='1",
                          value, re.I):
        return xv_error(m)
    rest = value[value.index("'") + 1:] + "' AND approved=1 ORDER BY date DESC"
    return MYSQL_SYNTAX % rest[:80]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=iso-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Server", "Apache/1.3.33 (Unix) PHP/4.3.10")
        self.send_header("X-Powered-By", "PHP/4.3.10")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def page(self, title, content):
        if MODE == "generic":
            return GENERIC_PAGE.format(content=content)
        return PAGE.format(title=title, content=content, footer=footer())

    def db_error(self, query, err):
        if MODE == "generic":
            return GENERIC_PAGE.format(content="<b>Database error:</b> %s<br>\nQuery: %s\n" % (err, query))
        return PAGE.format(title="Error", footer=footer(), content=(
            "<b>MySQL error reported!</b><p><b>Script:</b> %s/showgallery.php<p>Query: %s"
            "<p>Result: %s<p>Database: photopost" % (BASE, query, err)))

    def vuln(self, param):
        return MODE in ("vuln", "vuln_old", "generic") and param not in FIXED

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}

        if MODE == "echo":
            self._send(200, PAGE.format(title="Index", footer=footer(),
                                        content="<p>Requested: " + unquote(self.path) + "</p>"))
            return

        if u.path == BASE + "/showgallery.php":
            self.gallery(q)
        elif u.path in (BASE + "/", BASE + "/index.php"):
            self._send(200, self.page("Home", '<a href="showgallery.php?cat=500">Landscapes</a>'))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()

    def gallery(self, q):
        cat = q.get("cat", "")
        ppuser = q.get("ppuser")
        if ppuser is not None and self.vuln("ppuser"):
            err = run_quoted(ppuser)
            if err:
                tmpl = GENERIC_USER_Q if MODE == "generic" else USER_Q
                self._send(200, self.db_error(tmpl % ppuser, err))
                return
        if cat and self.vuln("cat"):
            err = run_numeric(cat)
            if err:
                prefix = GENERIC_CAT_Q if MODE == "generic" else CAT_Q
                self._send(200, self.db_error(prefix + cat, err))
                return
        n = re.match(r"\d*", cat).group(0) or "0"
        parts = ["<h2>Category #%s</h2><p>No photos yet.</p>" % html.escape(n)]
        si = q.get("si")
        if si is not None:
            shown = si if self.vuln("si") else html.escape(si)
            parts.append('<form action="search.php"><input type="text" name="si" value="%s"></form>'
                         '<p>No results for %s</p>' % (shown, shown))
        page = q.get("page")
        if page is not None:
            shown = page if self.vuln("page") else html.escape(page)
            parts.append('<p>Page %s of 1</p>' % shown)
        self._send(200, self.page("Gallery", "\n".join(parts)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
