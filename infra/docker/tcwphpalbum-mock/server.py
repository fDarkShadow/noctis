#!/usr/bin/env python3
"""TCW PHP Album 1.0 mock — CVE-2010-2714 (album SQL injection) / CVE-2010-2715 (album XSS).

index.php?album=X runs, as in the real displays.php DisplaySubDir() (tarball 1.0):
    SELECT hidden FROM <pre>albums WHERE albumid=X;                      (ishidden)
    SELECT  * FROM <pre>shows WHERE root=X ORDER BY sid ASC;             (6 columns)
    SELECT * FROM <pre>albums WHERE root=X ORDER BY albumid ASC;         (7 columns)
    SELECT * FROM <pre>images WHERE albumid=X AND type<>'sid' ORDER BY picid ASC;  (7)
X is never quoted nor escaped. A failed query prints, through sql::error(),
    SQL failed.<br><b>Data:</b><query><Br><b>Error:</b><mysql_error()><Br>
raw. Album rows print their description in <FONT class="descrfont">, picture rows their
name in <FONT class="normal">, each value framed by "\r" (html::out). The footer is
    tcwphpalbum-1.0.1 by david 'bailopan' anderson

TCW_MODE:
  vuln     album reaches the queries raw: a number lists that album; a
           "<n> UNION [ALL] SELECT c1..c7-- " payload adds one album row and one picture
           row built from the selected values (MySQL: concat(0x<hex>,a*b), a*b, integers);
           anything else is an SQL error, printed with the raw query (XSS).
  mysql3   as vuln, on a MySQL 3.23 server without UNION: any UNION is a syntax error.
  patched  album is cast to an integer before use (nothing injected, nothing echoed).
  reflect  album is echoed raw in an error-like line but never evaluated by a database
           (XSS TP, SQL injection TN).
TCW_DIR: install prefix (default "/" = web root).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus
from mocklib import serve

MODE = os.environ.get("TCW_MODE", "patched")
DIR = os.environ.get("TCW_DIR", "/").rstrip("/")

ALBUMS = {0: [(1, "Holidays", "Summer 2003")], 1: [(2, "Kids", "Family")]}
PICTURES = {1: [(1, "Beach", "At the beach")]}

HEAD = ("<HTML>\r<HEAD>\r<style>body { font-family: verdana }</style>\r<TITLE>My Pics</TITLE>\r"
        "</HEAD>\r<BODY>\r<TABLE border=\"1\" class=\"main\" width=\"100%\" align=\"center\" "
        "cellpadding=\"5\">\r<TR>\r<TD>\r<h1>My Pics</h1>\r</TD>\r</TR>\r<TR>\r<TD>\r")
FOOT = ("</TD>\r</TR>\r</TABLE>\r<FONT class=\"descrfont\">\r<a href=\"admin.php\">[ admin ]</a>\r"
        "<br>\rtcwphpalbum-1.0.1 by david 'bailopan' anderson\r</FONT>\r</BODY>\r</HTML>\r")


def split_top(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [c.strip() for c in out]


def mysql_value(expr):
    """Evaluate the few MySQL expressions a UNION column may carry; None = SQL error."""
    e = expr.strip()
    if re.fullmatch(r"-?\d+", e):
        return e
    m = re.fullmatch(r"(\d+)\s*\*\s*(\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"0x([0-9a-fA-F]{2})+", e):
        return bytes.fromhex(e[2:]).decode("latin-1")
    m = re.fullmatch(r"(?i)concat\((.*)\)", e)
    if m:
        parts = [mysql_value(p) for p in split_top(m.group(1))]
        return None if any(p is None for p in parts) else "".join(parts)
    return None


def run_query(raw, table, ncols):
    """Rows of a 'WHERE col=<raw>' query on table; None on a syntax error, "columns" on a
    UNION column-count error."""
    m = re.match(r"\s*(-?\d+)\s*(.*)$", raw, re.S)
    if not m:
        return None
    key, rest = int(m.group(1)), m.group(2)
    rows = list((ALBUMS if table == "albums" else PICTURES).get(key, []))
    if not rest.strip():
        return rows
    if MODE == "mysql3":
        return None
    u = re.fullmatch(r"(?is)union\s+(?:all\s+)?select\s+(.*?)\s*(?:--\s.*|#.*)?", rest)
    if not u:
        return None
    cols = split_top(u.group(1))
    if len(cols) != ncols:
        return "columns"                  # "different number of columns"
    vals = [mysql_value(c) for c in cols]
    if any(v is None for v in vals):
        return None
    if table == "albums":                 # albumid, name, descr, icon, root, stamp, hidden
        rows.append((vals[0], vals[1], vals[2]))
    else:                                 # picid, albumid, name, descr, type, filename, stamp
        rows.append((vals[0], vals[2], vals[3]))
    return rows


def sql_error(query, raw, columns=False):
    if columns:
        return ("SQL failed.<br>\r<b>Data:</b>%s<Br>\r<b>Error:</b>The used SELECT statements "
                "have a different number of columns<Br>\r" % query)
    near = query[query.find(raw):] if raw in query else query
    return ("SQL failed.<br>\r<b>Data:</b>%s<Br>\r<b>Error:</b>You have an error in your SQL "
            "syntax.  Check the manual that corresponds to your MySQL server version for the "
            "right syntax to use near '%s' at line 1<Br>\r" % (query, near[:80]))


def album_page(raw):
    out = ""
    if MODE == "patched":
        m = re.match(r"\s*(-?\d+)", raw)
        raw = str(int(m.group(1))) if m else "0"
    if MODE == "reflect":
        out += "Album not found: %s<br>\r" % raw
        raw = "0"
    queries = [("SELECT hidden FROM tcw_albums WHERE albumid=%s;" % raw, None, 1),
               ("SELECT  * FROM tcw_shows WHERE root=%s ORDER BY sid ASC;" % raw, None, 6),
               ("SELECT * FROM tcw_albums WHERE root=%s ORDER BY albumid ASC;" % raw, "albums", 7),
               ("SELECT * FROM tcw_images WHERE albumid=%s AND type<>'sid' ORDER BY picid ASC;"
                % raw, "images", 7)]
    albums, pictures = [], []
    for q, table, ncols in queries:
        rows = run_query(raw, table or "albums", ncols)
        if rows is None or rows == "columns":
            out += sql_error(q, raw, rows == "columns")
        elif table == "albums":
            albums = rows
        elif table == "images":
            pictures = rows
    out += "<TABLE border=\"1\" class=\"pics\" width=\"100%\">\r<TR>\r"
    for a in albums:
        out += ("<TD class=\"row1\" width=\"20%%\">\r<center>\r<a href=\"index.php?album=%s\">"
                "<img src=\"albums/folder.png\" border=\"0\"></a>\r</center>\r</TD>\r" % a[0])
    for p in pictures:
        out += ("<TD class=\"row1\" width=\"20%%\">\r<center>\r<a href=\"index.php?pic=%s&page=0"
                "&album=1\"><img src=\"photos/__mini_%s.png\" border=\"0\"></a>\r</center>\r"
                "</TD>\r" % (p[0], p[0]))
    out += "</TR>\r<TR>\r"
    for a in albums:
        out += ("<TD class=\"albdesrow\">\r<center>\rAlbum: %s\r<br>\r<FONT class=\"descrfont\">"
                "\r%s\r<br>\r<i>(0) views</i>\r</FONT>\r</center>\r</TD>\r" % (a[1], a[2]))
    for p in pictures:
        out += ("<TD class=\"albdesrow\">\r<center>\r<FONT class=\"normal\">\r%s\r</FONT>\r<br>\r"
                "<FONT class=\"descrfont\">\r%s\r<br>\r</FONT>\r</center>\r</TD>\r" % (p[1], p[2]))
    out += ("</TR>\r</TABLE>\r<FONT class=\"normal\">\rPage: \r<a href=\"index.php?album=%s"
            "&page=0\">1</a>\r</FONT>\r" % raw)
    return out


HOME = ("<TABLE border=\"1\" class=\"pics\" width=\"100%\">\r<TR>\r<TD class=\"row1\">\r"
        "<a href=\"index.php?album=1\"><img src=\"albums/folder.png\" border=\"0\"></a>\r</TD>\r"
        "</TR>\r</TABLE>\r")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if not path.startswith(DIR + "/"):
            return self._send(404, "Not found", "text/plain")
        page = path[len(DIR):]
        if page not in ("/", "/index.php"):
            return self._send(404, "Not found", "text/plain")
        params = {}
        for kv in query.split("&"):
            k, _, v = kv.partition("=")
            params.setdefault(unquote_plus(k), unquote_plus(v))
        album = params.get("album", "")
        body = album_page(album) if album else HOME
        return self._send(200, HEAD + body + FOOT)

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
