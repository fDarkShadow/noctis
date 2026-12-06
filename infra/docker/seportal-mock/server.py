#!/usr/bin/env python3
"""Mock for CVE-2008-5191 — SePortal 2.4 poll.php "poll_id" SQL injection.

Vuln (poll.php, SePortal <= 2.4, no authentication): poll_id is pasted into a quoted
query, and the 10-column row is printed (column 2 = the poll question):
    SELECT * FROM seportal_polls WHERE poll_id='$poll_id'
index.php ends with "Powered by <a ...>SePortal</a> 2.4". A tiny evaluator emulates
MySQL/MariaDB for a UNION SELECT row (0x hex literals, integers, a*b, CONCAT()).

SEPORTAL_MODE:
  vuln     — SePortal 2.4, the query above.
  patched  — SePortal 2.5 footer, poll_id cast with intval().
  nopoll   — SePortal 2.4 footer, poll.php absent (404): only the version proves it.
  reflect  — (TN) not SePortal; the raw poll_id is echoed back unevaluated.
SEPORTAL_DIR (e.g. /seportal) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SEPORTAL_MODE", "patched")
BASE = os.environ.get("SEPORTAL_DIR", "").rstrip("/")
NCOLS = 10
VERSION = "2.5" if MODE == "patched" else "2.4"
# poll_id, question, + 8 more columns
POLLS = [["1", "Do you like SePortal?", "1", "1", "1", "1", "1", "1", "1", "1"]]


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


def run_query(pid):
    """Rows of "... WHERE poll_id='$pid'"."""
    s = re.sub(r"/\*.*?\*/", " ", pid, flags=re.S)
    m = re.fullmatch(r"([^']*)'?\s*(?:union\s+(?:all\s+)?select\s+(.*?)\s*(?:#|--\s.*)?)?", s, re.I | re.S)
    if not m:
        raise SqlError("syntax")
    rows = [p for p in POLLS if p[0] == m.group(1).strip()]
    if m.group(2) is not None:
        cols = split_top(m.group(2))
        if len(cols) != NCOLS:
            raise SqlError("The used SELECT statements have a different number of columns")
        rows = rows + [[ev(c) for c in cols]]
    return rows


def php_intval(v):
    m = re.match(r"\s*([+-]?\d+)", v)
    return int(m.group(1)) if m else 0


def page(inner):
    return ("<html><head><title>SePortal</title></head><body>\n" + inner
            + "\n<div id=\"footer\">Powered by <a href=\"http://www.seportal.org\">SePortal</a> "
            + VERSION + "</div>\n</body></html>\n")


def poll_page(rows):
    if not rows:
        return page("<p>No such poll.</p>")
    return page("<h2>Poll</h2><div class=\"question\">" + rows[0][1] + "</div>")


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
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if MODE == "reflect":
            if url.path in (BASE + "/", BASE + "/index.php"):
                return self._send(200, "<html><body>Hello</body></html>")
            return self._send(200, "<html><body>" + (q.get("poll_id", [""])[0]) + "</body></html>")
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, page("<h1>News</h1>"))
        if url.path == BASE + "/poll.php" and MODE != "nopoll":
            pid = q.get("poll_id", [""])[0]
            if MODE == "patched":
                n = str(php_intval(pid))
                return self._send(200, poll_page([p for p in POLLS if p[0] == n]))
            try:
                rows = run_query(pid)
            except SqlError:
                return self._send(200, page("<p>Warning: mysql_fetch_array(): supplied argument "
                                            "is not a valid MySQL result resource</p>"))
            return self._send(200, poll_page(rows))
        return self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
