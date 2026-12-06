#!/usr/bin/env python3
"""Mock for CVE-2009-4360 — XOOPS Content module 0.5 index.php id SQL injection.

Vuln (Content 0.5): modules/content/index.php runs
    SELECT * FROM xoops_content WHERE storyid=<id>
(id unquoted, 11 columns) and prints the row's 4th column (title) and 5th column
(text) inside the default XOOPS theme ("blockTitle" / "blockContent" classes), as in
the public PoC (id=-1 UNION SELECT 1,2,3,@@version,5,...,11-- shows the version).
A tiny expression evaluator emulates MySQL/MariaDB for the UNION SELECT row (0x hex
literals, integers, a*b, CONCAT()) and for extractvalue(1,concat(0x7e,a*b))
(XPATH syntax error: '~<product>'). "-- " / "#" comment the rest out. With XOOPS
debug on, an SQL error is shown by the logger, HTML-escaped (&#039;).
XOOPS_CONTENT_COLS (default 11) changes the table's column count, so a UNION built
for 11 columns errors and only the error-based probe can prove the injection.
Patched (TN, no upstream fix exists — models an intval() cast): a non-numeric id
selects nothing. Reflect (TN): the raw id is echoed back unevaluated in the page.
XOOPS_CONTENT_DIR (e.g. /xoops) serves XOOPS under a sub-directory.
Every page sets "PHPSESSID=…; path=/" like a real XOOPS first visit.
"""
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("XOOPS_CONTENT_MODE", "patched")
BASE = os.environ.get("XOOPS_CONTENT_DIR", "").rstrip("/")
NCOLS = int(os.environ.get("XOOPS_CONTENT_COLS", "11"))
ROWS = {1: ["1", "0", "1", "Welcome", "Welcome to our XOOPS site.", "1", "0", "1",
            "0", "1", "1"]}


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


SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to "
          "your MySQL server version for the right syntax to use")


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
    if e.lower() == "@@version":
        return "5.0.51a-24"
    raise SqlError(SYNTAX)


def strip_comment(s):
    return re.sub(r"(?:--\s.*|#.*)$", "", s, flags=re.S).strip()


def run_query(raw_id):
    """Rows of SELECT * FROM xoops_content WHERE storyid=<raw_id>."""
    if re.search(r"--(?!\s)\S", raw_id):
        raise SqlError(SYNTAX)
    q = strip_comment(re.sub(r"--$", "-- ", raw_id))
    m = re.fullmatch(r"(-?\d+)", q)
    if m:
        row = ROWS.get(int(m.group(1)))
        return [row] if row else []
    m = re.fullmatch(r"(-?\d+)\s+and\s+extractvalue\(\s*1\s*,\s*(.*)\)", q, re.I | re.S)
    if m:
        raise SqlError("XPATH syntax error: '" + ev(m.group(2)) + "'")
    m = re.fullmatch(r"(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*)", q, re.I | re.S)
    if not m:
        raise SqlError(SYNTAX)
    rows = []
    first = ROWS.get(int(m.group(1)))
    if first:
        rows.append(first)
    cols = split_top(m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    rows.append([ev(c) for c in cols])
    return rows


def page(title, text, extra=""):
    return ("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\">\n"
            "<html><head><meta name=\"generator\" content=\"XOOPS\" />"
            "<title>XOOPS Site - " + title + "</title></head><body>\n"
            "<table><tr><td id=\"leftcolumn\"><div class=\"blockTitle\">Main Menu</div>"
            "<div class=\"blockContent\"><a href=\"/modules/content/\">Content</a></div>"
            "</td><td id=\"centerCcolumn\"><div class=\"blockTitle\">" + title
            + "</div>\n<div class=\"blockContent\">" + text + "</div></td></tr></table>\n"
            + extra + "</body></html>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=ISO-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "PHPSESSID=3c5c2f0b8f0e4a7d9b1e6a2f4d8c0e1a; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path not in (BASE + "/modules/content/index.php", BASE + "/modules/content/"):
            return self._send(404, "Not found")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        raw_id = q.get("id", ["1"])[0]
        if MODE == "patched":
            m = re.match(r"\s*([+-]?\d+)", raw_id)
            row = ROWS.get(int(m.group(1)) if m else 0)
            if not row:
                return self._send(200, page("Content", "No content found."))
            return self._send(200, page(row[3], row[4]))
        if MODE == "reflect":
            return self._send(200, page("Content", "No content found for id "
                                        + html.escape(raw_id)))
        query = "SELECT * FROM xoops_content WHERE storyid=" + raw_id
        try:
            rows = run_query(raw_id)
        except SqlError as e:
            log = ("<div id=\"xo-logger-output\"><table><tr><td class=\"odd\">"
                   + html.escape(query, quote=True) + "<br /><b>Error number:</b> 1105<br />"
                   "<b>Error message:</b> " + html.escape(str(e), quote=True)
                   + "</td></tr></table></div>\n")
            return self._send(200, page("Content", "No content found.", log))
        if not rows:
            return self._send(200, page("Content", "No content found."))
        row = rows[0]  # the module fetches the first row only
        return self._send(200, page(row[3], row[4]))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
