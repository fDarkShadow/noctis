#!/usr/bin/env python3
"""Mock for CVE-2009-4794 — Community CMS <= 0.5 view.php article_id SQL injection.

Vuln (Community CMS 0.5): view.php runs
    SELECT * FROM comcms_news WHERE id = <article_id> LIMIT 1
(article_id unquoted, 9 columns: id, page, name, description, author, date,
date_edited, image, showdate) and prints the row's name in <title> and <strong>, then
its description. A tiny expression evaluator emulates MySQL/MariaDB for a UNION
[ALL] SELECT row (0x hex literals, integers, a*b, CONCAT()); "-- " / "#" comment the
rest out, otherwise the " LIMIT 1" tail stays (valid after a UNION). Any SQL error or
an empty result gives the 404 "The article you requested could not be found." page
(view.php reads num_rows on the failed result). No article_id: 404 "No article to be
displayed.". COMCMS_COLS=8 emulates the 0.4 table (no date_edited).
Patched (0.6, commit 77b7809): article_id is cast to int ((int)"-1 UNION..." == -1),
so the injection never reaches the database.
Reflect (TN): the raw article_id is echoed back unevaluated in the page.
COMCMS_DIR (e.g. /cms) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("COMCMS_MODE", "patched")
BASE = os.environ.get("COMCMS_DIR", "").rstrip("/")
NCOLS = int(os.environ.get("COMCMS_COLS", "9"))
ARTICLE = ["1", "1", "Welcome to Community CMS ALPHA!",
           "<p>Welcome to Community CMS, the web content system aimed at non-profit "
           "organizations and communities.</p>", "Administrator", "2008-06-20 22:25:38",
           None, None, "1"]
ROWS = {1: ARTICLE[:NCOLS] if NCOLS == 9 else ARTICLE[:6] + ARTICLE[7:]}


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
    if re.fullmatch(r"-?\d+", e) or e.upper() == "NULL":
        return e
    raise SqlError("syntax")


def run_query(raw_id):
    """Rows of SELECT * FROM comcms_news WHERE id = <raw_id> LIMIT 1."""
    q = raw_id + " LIMIT 1"
    q = re.sub(r"(?:--\s.*|#.*)$", "", q, flags=re.S).strip()
    q = re.sub(r"(?i)\s+limit\s+1$", "", q).strip()
    m = re.fullmatch(r"(-?\d+)", q)
    if m:
        row = ROWS.get(int(m.group(1)))
        return [row] if row else []
    m = re.fullmatch(r"(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*)", q, re.I | re.S)
    if not m:
        raise SqlError("syntax")
    rows = []
    first = ROWS.get(int(m.group(1)))
    if first:
        rows.append(first)
    cols = split_top(m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    rows.append([ev(c) for c in cols])
    return rows[:1]


def page(title, content):
    return ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN"\n'
            '  "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\n<html>\n<head>\n'
            "<title>" + title + "</title>\n</head>\n<body>\n  " + content
            + "\n</body>\n</html>\n")


NOT_FOUND = page("Article Not Found", "The article you requested could not be found.")


def php_int(s):
    m = re.match(r"\s*([+-]?\d+)", s)
    return int(m.group(1)) if m else 0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path != BASE + "/view.php":
            return self._send(404, "Not found")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        raw_id = q.get("article_id", [""])[0]
        if MODE == "patched":
            raw_id = str(php_int(raw_id))
            if raw_id == "0":
                return self._send(404, page("Article Not Found", "No article to be displayed."))
        if raw_id == "":
            return self._send(404, page("Article Not Found", "No article to be displayed."))
        if MODE == "reflect":
            return self._send(404, page("Article Not Found",
                                        "The article " + raw_id + " could not be found."))
        try:
            rows = run_query(raw_id)
        except SqlError:
            rows = []
        if not rows:
            return self._send(404, NOT_FOUND)
        row = rows[0]
        name = row[2] or ""
        return self._send(200, page(name, "<strong>" + name + "</strong><br /><br />"
                                    + (row[3] or "")))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
