#!/usr/bin/env python3
"""Mock for CVE-2009-4719 — Discloser index.php "more" SQL injection.

Vuln (index.php → inc/displayposts.php, Discloser 0.0.4-rc2 and 0.0.4, no authentication):
    $query = mysql_query(<SELECT posts.* ... ORDER BY id DESC LIMIT 15>);
    if (!mysql_num_rows($query) > 0) { print "No Posts.  Go to admin.php first, please."; exit; }
    if (isset($_GET['more'])) {
        $more = $_GET['more'];
        $query = mysql_query("select discloser_posts.*, discloser_users.username,
            discloser_users.email from discloser_posts, discloser_users
            where discloser_posts.poster = discloser_users.username
            and discloser_posts.id = $more");
        $row = mysql_fetch_array($query);
        $postclass = new $row[1];          // post type = plugin class ("long" / "short")
        $to_display = $postclass->display_longpost($row);
        print ... "<span id=subject>" . $to_display['subject'] . "</span>" ...
The query has 10 columns (8 from posts + username + email). A tiny evaluator emulates
MySQL/MariaDB for a UNION SELECT row (0x hex literals, integers, a*b, CONCAT()).
index.php?page=aboutdiscloser prints "This site is running Discloser version: 0.0.4-rc1"
(currentversion() was never bumped for rc2 / 0.0.4).

DISCLOSER_MODE:
  vuln     — the query above.
  patched  — "more" is cast with intval() (no fixed release exists: this is a hardened
             install). The UNION never runs; the version page is unchanged.
  empty    — vuln code, fresh install with no post: every listing page stops at
             "No Posts.  Go to admin.php first, please." before "more" is read.
  reflect  — (TN) the raw "more" value is printed as the post subject, unevaluated.
DISCLOSER_DIR (e.g. /discloser) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DISCLOSER_MODE", "patched")
BASE = os.environ.get("DISCLOSER_DIR", "").rstrip("/")
NCOLS = 10
# id, type, subject, poster, posttime, edittime, content, longcontent, username, email
POSTS = [
    ["1", "long", "Hello world", "admin", "2009-07-20 10:00:00", None,
     "First post.", "The long part of the first post.", "admin", "mailto:admin@example.org"],
]

TOP = ("<!DOCTYPE HTML \"-//W3C//DTD HTML 4.01 Transitional//EN\" "
       "\"http://www.w3.org/TR/html4/loose.dtd\">\n<html>\n<head>\n"
       "<title>discloser basic template</title>\n"
       "<link rel=\"stylesheet\" href=\"./content/style.css\" type=\"text/css\">\n"
       "</head>\n<body>\n<center>\n<table border=0 valign=top width=50%><tr><td>\n"
       "<div id=main>\n<div id=header>\n\t\tDiscloser\n\t</div>\n")
BOTTOM = "\n\t</div>\n</td></tr></table>\n</center>\n</body>\n</html>\n"
ABOUT = ("<p>Discloser is a webjournal/blog written in PHP using MySQL.</p>\n"
         "<p>This site is running Discloser version: 0.0.4-rc1</p>")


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


def run_query(more):
    """Rows of "... and discloser_posts.id = $more"."""
    s = re.sub(r"/\*.*?\*/", " ", more, flags=re.S)
    s = re.split(r"#|--\s", s, maxsplit=1)[0]
    m = re.fullmatch(r"\s*(-?\d+)\s*(?:union\s+(?:all\s+)?select\s+(.*?))?\s*", s, re.I | re.S)
    if not m:
        raise SqlError("syntax")
    rows = [p for p in POSTS if p[0] == str(int(m.group(1)))]
    if m.group(2) is not None:
        cols = split_top(m.group(2))
        if len(cols) != NCOLS:
            raise SqlError("The used SELECT statements have a different number of columns")
        rows = rows + [[ev(c) for c in cols]]
    return rows


def php_intval(v):
    m = re.match(r"\s*([+-]?\d+)", v)
    return int(m.group(1)) if m else 0


def long_post(row):
    return ("<div id=\"date\">Monday, July 20 2009</div>"
            "<span id=subject>" + (row[2] or "") + "</span>"
            "<div id=\"time\">10:00:00 AM by <a href=\"" + (row[9] or "") + "\">"
            + (row[3] or "") + "</a></div>"
            "<div id=\"post\">" + (row[6] or "") + "</div><div id=\"longpost\">"
            + (row[7] or "") + "</div>")


FETCH_WARN = ("<br />\n<b>Warning</b>:  mysql_fetch_array(): supplied argument is not a "
              "valid MySQL result resource in <b>/var/www/discloser/inc/displayposts.php</b> "
              "on line <b>50</b><br />\n")
NO_CLASS = ("<br />\n<b>Fatal error</b>:  Class name must be a valid object or a string in "
            "<b>/var/www/discloser/inc/displayposts.php</b> on line <b>51</b><br />\n")


def render_more(rows, warn=""):
    if not rows:
        return TOP + warn + NO_CLASS
    row = rows[0]
    if row[1] not in ("long", "short"):
        return (TOP + "<br />\n<b>Fatal error</b>:  Class '" + (row[1] or "")
                + "' not found in <b>/var/www/discloser/inc/displayposts.php</b> on line "
                "<b>51</b><br />\n")
    return TOP + long_post(row) + BOTTOM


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
        if url.path not in (BASE + "/", BASE + "/index.php"):
            return self._send(404, "<h1>Not Found</h1>")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        page = q.get("page", [None])[0]
        if page == "aboutdiscloser":
            return self._send(200, TOP + ABOUT + BOTTOM)
        if MODE == "empty":
            return self._send(200, TOP + "No Posts.  Go to admin.php first, please.")
        more = q.get("more", [None])[0]
        if more is None:
            listing = "".join(
                "<span id=subject>" + p[2] + "</span><div id=\"post\">" + p[6]
                + "<span id=morelink><center>[ <a href=\"index.php?more=" + p[0]
                + "\">More</a> (32 chars) ]</center></span></div>" for p in POSTS)
            return self._send(200, TOP + listing + BOTTOM)
        if MODE == "reflect":
            row = list(POSTS[0])
            row[2] = more
            return self._send(200, render_more([row]))
        if MODE == "patched":
            n = str(php_intval(more))
            return self._send(200, render_more([p for p in POSTS if p[0] == n]))
        try:
            rows = run_query(more)
        except SqlError:
            return self._send(200, render_more([], FETCH_WARN))
        return self._send(200, render_more(rows))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
