#!/usr/bin/env python3
"""Mock for CVE-2010-4917 — A-Blog 2.0 search.php words SQL injection.

Vuln (search.php → sources/search.php, no authentication):
    $search = str_replace(" ", "%", trim($_GET['words']));
    SELECT * FROM site_news WHERE title LIKE '%$search%' OR home_text LIKE '%$search%'
        OR extended_text LIKE '%$search%'
    ... or die ("Couldnt execute query");
Every returned row is printed as <li><a href='blog.php?view=news&amp;id=$id'
title='Read $title'>$title</a></li>; site_news has 10 columns (title is the 2nd).
The page also prints "Search Results - $search" (raw). A tiny evaluator emulates
MySQL/MariaDB for a UNION SELECT row (0x hex literals, integers, a*b, CONCAT()), with
/**/ as separator and "#" / "-- " commenting out the rest of the query.
Patched: words is escaped (mysql_real_escape_string) before the query — no fixed
release exists; this is what a hardened install looks like. The UNION never runs.
Reflect (TN): the raw words value is also listed as a news title, unevaluated.
ABLOG_DIR (e.g. /blog) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ABLOG_MODE", "patched")
BASE = os.environ.get("ABLOG_DIR", "").rstrip("/")
NCOLS = 10
NEWS = [
    ["1", "Welcome to A-Blog", "Your new blog is installed.", "", "admin", "3", "6", "2",
     "December 30, 2005", "1"],
    ["2", "Second post", "Some more text.", "", "admin", "1", "6", "2",
     "January 2, 2006", "1"],
]
TOP = ("<html><head><title>My Blog - Powered By A-Blog 2.0</title>"
       "<link rel='stylesheet' href='theme/style.css' /></head><body>"
       "<table class='main'>\n")
BOTTOM = ("</table><!--A-Blog developed, designed and coded by Edward Yarnold.-->"
          "</body></html>\n")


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
    raise SqlError("syntax")


def like(pattern, text):
    rx = "".join(".*" if ch == "%" else "." if ch == "_" else re.escape(ch)
                 for ch in pattern)
    return re.fullmatch(rx, text, re.I | re.S) is not None


def run_query(search):
    """Rows of the search query with $search pasted into the first LIKE string."""
    if "'" not in search:
        pat = "%" + search.replace("\\", "") + "%"
        return [r for r in NEWS if like(pat, r[1]) or like(pat, r[2]) or like(pat, r[3])]
    # the first quote closes title LIKE '%<head>
    head, tail = search.split("'", 1)
    rows = [r for r in NEWS if like("%" + head + "%", r[1])]
    tail = tail.replace("/**/", " ")
    tail = re.sub(r"(?:#|--\s).*$", "", tail, flags=re.S)
    if re.search(r"(?:#|--\s)", search.split("'", 1)[1].replace("/**/", " ")) is None:
        # nothing comments out the rest of the query: the trailing %' ... breaks it
        raise SqlError("syntax")
    m = re.fullmatch(r"\s*union\s+(?:all\s+)?select\s+(.*?)\s*", tail, re.I | re.S)
    if not m:
        raise SqlError("syntax")
    cols = split_top(m.group(1))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    return rows + [[ev(c) for c in cols]]


def page(search, rows):
    out = ("<tr><td class='maintdtl'></td><td class='maintdtm' align='center' "
           "valign='middle'>Search Results - " + search + "</td><td class='maintdtr'></td></tr>"
           "<tr><td class='maintdl'>&nbsp;</td><td align='left' valign='top' class='maintdc'><br />"
           "<center><strong>We have found " + str(len(rows)) + " results.</strong></center><br /><ul>")
    for r in rows:
        out += ("<li><a href='blog.php?view=news&amp;id=" + r[0] + "' title='Read " + r[1]
                + "'>" + r[1] + "</a></li>")
    out += "</ul></td><td class='maintdr'>&nbsp;</td></tr>"
    return TOP + out + BOTTOM


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, TOP + "<tr><td>Latest news</td></tr>" + BOTTOM)
        if url.path != BASE + "/search.php":
            return self._send(404, "<h1>Not Found</h1>")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        words = q.get("words", [None])[0]
        if words == "":
            # callback_js("page=results&words=$searchwords")
            return self._send(200, "<script language=\"JavaScript\">\n<!--\n"
                              "parent.location=\"" + BASE + "/search.php?page=results&words=\";\n"
                              "// -->\n</script>\n" + page("", NEWS))
        search = (words or "").strip(" \t\n\r\0\x0b").replace(" ", "%")
        if MODE == "reflect":
            row = ["1", search] + [""] * (NCOLS - 2)
            return self._send(200, page(search, [row]))
        if MODE == "patched":
            search_sql = search.replace("\\", "\\\\").replace("'", "\\'")
            pat = "%" + search_sql.replace("\\'", "'").replace("\\\\", "\\") + "%"
            rows = [r for r in NEWS if like(pat, r[1]) or like(pat, r[2]) or like(pat, r[3])]
            return self._send(200, page(search, rows))
        try:
            rows = run_query(search)
        except SqlError:
            # or die ("Couldnt execute query") after the page header was sent
            return self._send(200, TOP + "Couldnt execute query")
        return self._send(200, page(search, rows))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
