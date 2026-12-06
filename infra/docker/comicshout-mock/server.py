#!/usr/bin/env python3
"""Mock for CVE-2008-6425 — ComicShout <= 2.8 news.php news_id SQL injection.

news.php always answers 200 with the theme page ("Powered by ComicShout").
Vuln: getNews() single mode runs
    SELECT * FROM news WHERE news_id=<id> ORDER BY news_date DESC LIMIT 0,3
(id unquoted, 4 columns: news_id, news_date, news_title, news_text) and prints
every row as <li><h5>date</h5><h3><a href="news.php?news_id=ID">TITLE</a></h3><p>TEXT</p>.
A tiny expression evaluator emulates MySQL/MariaDB for the UNION SELECT row
(0x hex literals, integers, a*b, CONCAT()); "-- "/"#" comment the rest out, and
no comment at all is fine too (the trailing ORDER BY news_date ... LIMIT 0,3 is a
valid UNION tail: checked on MariaDB 10.11 through PHP mysqli). A column-count
mismatch or an unknown expression gives the page's "Error: ..." die().
Patched: news_id goes through intval() (SourceForge package of September 2008) —
the UNION is cut off and -1 matches no row.
Reflect (TN): the raw news_id is echoed back unevaluated.
COMICSHOUT_DIR (e.g. /comic) serves the application under a sub-directory.
"""
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("COMICSHOUT_MODE", "patched")
VULN_MODE = MODE == "vuln"
BASE = os.environ.get("COMICSHOUT_DIR", "").rstrip("/")
NCOLS = 4
NEWS = {4: ["4", "May 1, 2008", "Site launched", "Welcome to our new web comic!"]}


class SqlError(Exception):
    pass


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
    return [x.strip() for x in out]


def ev(e):
    e = e.strip()
    m = re.fullmatch(r"(?i)concat\((.*)\)", e, re.S)
    if m:
        return "".join(ev(x) for x in split_top(m.group(1)))
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", e)
    if m and len(m.group(1)) % 2 == 0:
        return bytes.fromhex(m.group(1)).decode("latin1")
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"-?\d+", e):
        return e
    raise SqlError(e)


def run_query(raw_id):
    """Rows of SELECT * FROM news WHERE news_id=<raw_id> ORDER BY ... LIMIT 0,3."""
    m = re.fullmatch(r"\s*(-?\d+)\s*", raw_id)
    if m:
        row = NEWS.get(int(m.group(1)))
        return [row] if row else []
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*?)\s*(?:--\s.*|#.*)?",
                     raw_id, re.I | re.S)
    if not m:
        raise SqlError(raw_id)
    rows = []
    first = NEWS.get(int(m.group(1)))
    if first:
        rows.append(first)
    cols = split_top(m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    rows.append([ev(c) for c in cols])
    return rows


def intval(s):
    m = re.match(r"\s*(-?\d+)", s)
    return int(m.group(1)) if m else 0


def page(news):
    return ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN"\n'
            '    "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\n'
            '<html xmlns="http://www.w3.org/1999/xhtml">\n<head><title>My Web Comic</title></head>\n'
            '<body><div id="page_wrapper"><div id="content_wrapper">\n'
            '<div id="column_center"><div id="subpage_center"><h2>News</h2>\n'
            + news + '\n</div></div></div>\n<div id="footer"><h4>&copy; 2008 My Web Comic<br />'
            'Powered by <a href="http://www.comicshout.com">ComicShout</a> v2.8 &copy; 2008 '
            '<a href="http://www.omegavortex.net">Omega Vortex Corporation</a></h4></div>\n'
            '</div></body></html>')


def news_list(rows):
    out = "<ul>"
    for r in rows:
        # convertTS(news_date): substr() pieces into mktime(); non-date values give
        # a PHP 5 warning and an odd date — the column is never echoed raw
        date = r[1] if r in NEWS.values() else "November 30, 1999"
        out += ('<li><h5>' + date + '</h5><h3><a href="news.php?news_id=' + r[0] + '">'
                + r[2] + '</a></h3><p>' + r[3] + '</p>')
    return out + "</ul>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path != BASE + "/news.php":
            return self._send(404, "Not found")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        raw_id = q.get("news_id", [""])[0]
        if MODE == "reflect":
            return self._send(200, page("<ul></ul><p>No news item " + html.escape(raw_id) + "</p>"))
        if raw_id == "":
            return self._send(200, page(news_list(list(NEWS.values()))))
        if not VULN_MODE:
            row = NEWS.get(intval(raw_id))
            return self._send(200, page(news_list([row] if row else [])))
        try:
            rows = run_query(raw_id)
        except SqlError as e:
            # getNews(): mysql_query(...) or die("Error: " . mysql_error()) — mid-page
            return self._send(200, page("Error: You have an error in your SQL syntax near '"
                                        + html.escape(str(e))[:40] + "'"))
        return self._send(200, page(news_list(rows)))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
