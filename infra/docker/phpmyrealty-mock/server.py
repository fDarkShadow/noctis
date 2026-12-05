#!/usr/bin/env python3
"""Mock for CVE-2008-3861 — phpMyRealty 1.0.7 - 1.0.9 pages.php id / search.php price_max SQL injection.

Every page carries the "Powered by phpMyRealty.com" footer (all modes).
Vuln:
  pages.php?id=<id> runs   SELECT title, body, id FROM pmr_pages WHERE id=<id> LIMIT 1
  (3 columns, id unquoted) and prints column 1;
  search.php?price_min=<n>&price_max=<m> runs
  SELECT * FROM pmr_listings WHERE price>=<n> AND price<=<m> ORDER BY id DESC LIMIT 0,10
  (44 columns, both unquoted) and prints column 9 of each row.
  A tiny expression evaluator emulates MySQL 5.7+/MariaDB for UNION SELECT rows
  (0x hex literals, integers, a*b, CONCAT()): "-- " / "#" comment the rest of the
  query out; an unclosed "/*" while the query continues or a column-count
  mismatch gives the MySQL error text.
Patched: parameters are cast to int — the UNION is cut off, -999999 matches no row.
Reflect (TN): the raw parameter is echoed back unevaluated.
PMR_DIR (e.g. /phpmyrealty) serves the application under a sub-directory.
PMR_SEARCH_ONLY=1 (vuln): pages.php is fixed, only search.php is injectable.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PMR_MODE", "patched")
VULN_MODE = MODE == "vuln"
SEARCH_ONLY = os.environ.get("PMR_SEARCH_ONLY", "") == "1"
BASE = os.environ.get("PMR_DIR", "").rstrip("/")
PAGES = {1: ["About us", "Welcome to our real estate agency.", "1"]}
LISTING = ["1", "1", "House", "3", "2", "120", "Main street 1", "Springfield",
           "Nice family house", "250000"] + ["0"] * 34
FOOTER = ('<div class="footer">Powered by <a href="http://www.phpmyrealty.com">'
          'phpMyRealty.com</a></div>')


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


def union_rows(raw, ncols, plain_rows):
    """Value spliced unquoted before the rest of the query (which must be commented out)."""
    m = re.fullmatch(r"\s*(-?\d+)\s*", raw)
    if m:
        return plain_rows(int(m.group(1)))
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*?)(?:--\s.*|#.*)",
                     raw, re.I | re.S)
    if not m:
        raise SqlError(raw)
    rows = list(plain_rows(int(m.group(1))))
    cols = split_top(m.group(2))
    if len(cols) != ncols:
        raise SqlError("The used SELECT statements have a different number of columns")
    return rows + [[ev(c) for c in cols]]


def intval(s):
    m = re.match(r"\s*(-?\d+)", s)
    return int(m.group(1)) if m else 0


def page_rows(i):
    return [PAGES[i]] if i in PAGES else []


def listing_rows(pmin):
    return lambda pmax: [LISTING] if pmin <= 250000 <= pmax else []


SQL_ERR = ("You have an error in your SQL syntax; check the manual that corresponds "
           "to your MySQL server version for the right syntax to use")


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
        return ("<html><head><title>Real Estate</title></head><body>"
                + inner + FOOTER + "</body></html>")

    def _pages(self, q):
        raw = q.get("id", ["0"])[0]
        if MODE == "reflect":
            return self._send(200, self._page("<p>Page " + raw + " not found.</p>"))
        try:
            if VULN_MODE and not SEARCH_ONLY:
                rows = union_rows(raw, 3, page_rows)
            else:
                rows = page_rows(intval(raw))
        except SqlError:
            return self._send(200, self._page(SQL_ERR))
        if not rows:
            return self._send(200, self._page("<p>Page not found.</p>"))
        return self._send(200, self._page("<h1>" + rows[0][0] + "</h1><p>" + rows[0][1] + "</p>"))

    def _search(self, q):
        pmin = q.get("price_min", ["0"])[0]
        pmax = q.get("price_max", ["0"])[0]
        if MODE == "reflect":
            return self._send(200, self._page(
                "<p>No listings between " + pmin + " and " + pmax + ".</p>"))
        try:
            if VULN_MODE:
                rows = union_rows(pmax, 44, listing_rows(intval(pmin)))
            else:
                rows = listing_rows(intval(pmin))(intval(pmax))
        except SqlError:
            return self._send(200, self._page(SQL_ERR))
        if not rows:
            return self._send(200, self._page("<p>No listings found.</p>"))
        items = "".join("<li>" + r[8] + "</li>" for r in rows)
        return self._send(200, self._page("<ul>" + items + "</ul>"))

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, self._page(
                '<a href="pages.php?id=1">About us</a> <a href="search.php">Search</a>'))
        if url.path == BASE + "/pages.php":
            return self._pages(q)
        if url.path == BASE + "/search.php":
            return self._search(q)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
