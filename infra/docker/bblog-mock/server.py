#!/usr/bin/env python3
"""Mock for CVE-2004-1570 — bBlog 0.7.3 rss.php p[] SQL injection.

Vuln (bBlog 0.7.3 under register_globals): rss.php never initialises $p, so ?p[...]=
pre-fills it; make_post_query() extract()s every key over its defaults
(what="*", wherestart=" WHERE status='live' ", order=" ORDER BY posttime desc ",
limit=" LIMIT 0,10 ") and builds, unquoted,
    SELECT posts.$what, authors.nickname, authors.email, authors.fullname
    FROM bB_posts AS posts LEFT JOIN bB_authors AS authors ON ... $wherestart $where
    $order $limit
The RSS 0.92 template prints every row's title (htmlspecialchars). A tiny evaluator
emulates MySQL for that query: posts.<col> lists, WHERE 1=0, an empty ORDER BY and a
"UNION SELECT" in $limit (0x hex literals, integers, a*b, CONCAT()); a column-count
mismatch or "ORDER BY ... UNION" is an SQL error (ezSQL prints it, get_posts() returns
"No posts found").
Patched (0.7.4): `$p = array();` — every p[...] parameter is ignored.
Reflect (TN): the raw query string is also listed as an item title, unevaluated.
BBLOG_DIR (e.g. /blog) serves the application under a sub-directory.
"""
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BBLOG_MODE", "patched")
BASE = os.environ.get("BBLOG_DIR", "").rstrip("/")
POST_COLS = ["postid", "title", "body", "posttime", "modifytime", "status", "modifier",
             "sections", "ownerid", "hidefromhome", "allowcomments", "autodisabledate",
             "commentcount"]
POSTS = [
    {"postid": "1", "title": "Welcome to bBlog", "body": "Your new blog is installed.",
     "posttime": "1084500000", "modifier": "simple"},
]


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


def run_query(p):
    """Rows (dicts with a title) of make_post_query($p)."""
    what = p.get("what", "*")
    if what.strip() == "*":
        cols = list(POST_COLS)
    else:
        cols = []
        for i, c in enumerate(split_top(what)):
            c = c.strip()
            if i > 0:
                if not c.lower().startswith("posts."):
                    raise SqlError("syntax")
                c = c[6:]
            if c not in POST_COLS:
                raise SqlError("Unknown column")
            cols.append(c)
    ncols = len(cols) + 3
    wherestart = p.get("wherestart", " WHERE status='live' ").strip()
    if re.fullmatch(r"(?i)where\s+1\s*=\s*0", wherestart):
        rows = []
    elif re.fullmatch(r"(?i)where\s+status\s*=\s*'live'", wherestart) or wherestart == "":
        rows = [dict(r) for r in POSTS]
    else:
        raise SqlError("syntax")
    order = p.get("order", " ORDER BY posttime desc ").strip()
    if order and not re.fullmatch(r"(?i)order\s+by\s+\w+(\s+(asc|desc))?", order):
        raise SqlError("syntax")
    limit = p.get("limit", " LIMIT 0,%s " % p.get("num", "10")).strip()
    if re.fullmatch(r"(?i)limit\s+\d+\s*,\s*\d+", limit) or limit == "":
        return rows
    m = re.fullmatch(r"(?i)union\s+(?:all\s+)?select\s+(.*)", limit, re.S)
    if not m:
        raise SqlError("syntax")
    if order:
        raise SqlError("Incorrect usage of UNION and ORDER BY")
    vals = [ev(c) for c in split_top(m.group(1))]
    if len(vals) != ncols:
        raise SqlError("The used SELECT statements have a different number of columns")
    return rows + [dict(zip(cols, vals))]


def rss(rows, prefix=""):
    out = (prefix + '<rss version="0.92">\n  <channel>\n    <title>My bBlog</title>\n'
           "    <link>http://localhost" + BASE + "/</link>\n"
           "    <description>Just another bBlog</description>\n    <language>en</language>\n")
    for r in rows:
        out += ("    <item>\n      <title>" + html.escape(r.get("title", "")) + "</title>\n"
                "      <description>" + html.escape(r.get("body", "")) + "</description>\n"
                "      <pubDate>Fri, 14 May 2004 02:00:00 GMT</pubDate>\n"
                "      <link>http://localhost" + BASE + "/index.php?postid="
                + r.get("postid", "") + "</link>\n    </item>\n")
    return out + "  </channel>\n</rss>\n"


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
            return self._send(200, "<html><head><title>My bBlog</title></head><body>"
                              "<h1>My bBlog</h1>Powered by<br /><a href=\"http://www.bblog.com\">"
                              "bBlog</a> the free PHP Blogging script.</body></html>")
        if url.path != BASE + "/rss.php":
            return self._send(404, "<h1>Not Found</h1>")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        p = {}
        for k, v in q.items():
            m = re.fullmatch(r"p\[(\w+)\]", k)
            if m:
                p[m.group(1)] = v[0]
        if MODE == "reflect":
            row = {"postid": "1", "title": urllib.parse.unquote(url.query), "body": url.query}
            return self._send(200, rss([row] + POSTS), "text/xml")
        num = q.get("num", ["10"])[0]
        p = p if MODE == "vuln" else {}
        p["num"] = num if num.isdigit() else "10"
        try:
            rows = run_query(p)
        except SqlError as e:
            err = ("<div style=\"font-family: Arial;\"><b>SQL/DB Error --</b> [<font "
                   "color=\"000077\">" + str(e) + "</font>]</div>")
            return self._send(200, rss([{"title": "No posts found"}], err), "text/xml")
        if not rows:
            rows = [{"title": "No posts found"}]
        return self._send(200, rss(rows), "text/xml")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
