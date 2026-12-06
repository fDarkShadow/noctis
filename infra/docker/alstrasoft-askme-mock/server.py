#!/usr/bin/env python3
"""Mock for AlstraSoft AskMe Pro <= 2.1 SQL injection — CVE-2008-2902 / CVE-2007-4085.

Vuln:
  profile.php?id=<id>  runs  SELECT * FROM expert WHERE id=<id> LIMIT 1
      (25 columns, id unquoted) and prints column 2 (expert name)   — CVE-2008-2902
  forum_answer.php?que_id=<id>  runs
      SELECT * FROM answers WHERE que_id=<id> ORDER BY ans_id
      (10 columns, que_id unquoted, every row printed) and prints column 5 — CVE-2007-4085
A tiny expression evaluator emulates MySQL 5.7+/MariaDB for UNION SELECT rows
(0x hex literals, integers, a*b, CONCAT()); "/**/" is whitespace, "-- " / "#"
comment the rest out; an unclosed "/*" (the query goes on with LIMIT / ORDER BY)
or a column-count mismatch gives the MySQL error text.
Patched: both parameters are cast to int — the UNION is cut off, -1 matches no row.
Modes (ASKME_MODE): vuln, patched, reflect (raw parameter echoed back, TN),
profile (only profile.php injectable), forum (only forum_answer.php injectable).
ASKME_DIR (e.g. /askme) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ASKME_MODE", "patched")
BASE = os.environ.get("ASKME_DIR", "").rstrip("/")
PROFILE_VULN = MODE in ("vuln", "profile")
FORUM_VULN = MODE in ("vuln", "forum")

EXPERTS = {1: ["1", "drsmith"] + [str(i) for i in range(3, 26)]}
ANSWERS = {1: [["1", "1", "2", "1", "Restart the router first.", "0", "0", "0", "0", "0"]]}
FOOTER = "<p class=\"footer\">Powered By AlstraSoft AskMe Pro &copy; 2008</p>"
SQL_ERROR = ("You have an error in your SQL syntax; check the manual that corresponds "
             "to your MySQL server version for the right syntax to use")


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


def run_query(raw, table, ncols):
    """Rows of `SELECT * FROM <table> WHERE key=<raw> <tail>` (tail always present)."""
    s = re.sub(r"/\*\*/", " ", raw)
    m = re.fullmatch(r"\s*(-?\d+)\s*", s)
    if m:
        return table.get(int(m.group(1)), [])
    # the comment must swallow the trailing LIMIT / ORDER BY
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*?)(?:--\s.*|#.*)",
                     s, re.I | re.S)
    if not m:
        raise SqlError(raw)
    rows = list(table.get(int(m.group(1)), []))
    cols = split_top(m.group(2))
    if len(cols) != ncols:
        raise SqlError("The used SELECT statements have a different number of columns")
    return rows + [[ev(c) for c in cols]]


def intval(s):
    m = re.match(r"\s*(-?\d+)", s)
    return int(m.group(1)) if m else 0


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

    def _page(self, inner):
        return ("<html><head><title>AskMe Pro - Expert Advice</title></head><body>"
                + inner + FOOTER + "</body></html>")

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, self._page(
                '<a href="forum_answer.php?que_id=1">Latest answers</a>'))
        if url.path == BASE + "/profile.php":
            return self._profile(q.get("id", [""])[0])
        if url.path == BASE + "/forum_answer.php":
            return self._forum(q.get("que_id", [""])[0])
        return self._send(404, "Not found")

    def _profile(self, raw):
        if MODE == "reflect":
            return self._send(200, self._page("<p>No expert with id " + raw + ".</p>"))
        experts = {k: [v] for k, v in EXPERTS.items()}
        try:
            rows = (run_query(raw, experts, 25) if PROFILE_VULN
                    else experts.get(intval(raw), []))
        except SqlError:
            return self._send(200, self._page(SQL_ERROR))
        if not rows:
            return self._send(200, self._page("<p>Expert not found.</p>"))
        return self._send(200, self._page("<h2>Expert profile: " + rows[0][1] + "</h2>"))

    def _forum(self, raw):
        if MODE == "reflect":
            return self._send(200, self._page("<p>No answers for question " + raw + ".</p>"))
        try:
            rows = (run_query(raw, ANSWERS, 10) if FORUM_VULN
                    else ANSWERS.get(intval(raw), []))
        except SqlError:
            return self._send(200, self._page(SQL_ERROR))
        if not rows:
            return self._send(200, self._page("<p>No answers yet.</p>"))
        return self._send(200, self._page(
            "".join("<div class=\"answer\">" + r[4] + "</div>" for r in rows)))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
