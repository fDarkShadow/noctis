#!/usr/bin/env python3
"""Mock for CVE-2009-4889 — PHP-Fusion Book Panel infusion books.php bookid SQL injection.

Every page carries the "Powered by PHP-Fusion" footer (all modes).
Vuln: <BOOK_PATH>?bookid=<id> runs
    SELECT * FROM fusion_books WHERE book_id=<id>
(6 columns, bookid unquoted, nothing after it) and prints column 3 (the title).
A tiny expression evaluator emulates MySQL/MariaDB for UNION SELECT rows
(0x hex literals, integers, a*b, CONCAT(), @@version, user()); "--" / "#" end
the query; a column-count mismatch gives the MySQL error text.
Patched: bookid is cast to int — the UNION is cut off and -1 matches no row.
Reflect (TN): the raw bookid is echoed back unevaluated.
All modes: PHP-Fusion 6.x maincore.php GET filter — a value with "(...)" or a
double quote ends the request with an empty page (die()).
BOOK_PATH (default /infusions/book_panel/books.php) is where books.php is served.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BOOKPANEL_MODE", "patched")
VULN_MODE = MODE == "vuln"
BOOK_PATH = os.environ.get("BOOK_PATH", "/infusions/book_panel/books.php")
NCOLS = 6
BOOKS = {1: ["1", "1", "Learning PHP", "J. Doe", "An introduction to PHP.", "1230000000"]}
FOOTER = ('<div class="footer">Powered by <a href="http://www.php-fusion.co.uk">PHP-Fusion</a> '
          'copyright &copy; 2002 - 2009 by Nick Jones.</div>')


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
    if re.fullmatch(r"(?i)user\(\)", e):
        return "tpl@localhost"
    if re.fullmatch(r"(?i)@@version", e):
        return "5.7.44"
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
    m = re.fullmatch(r"\s*(-?\d+)\s*", raw_id)
    if m:
        return BOOKS.get(int(m.group(1)))
    # nothing follows the injected value: a bare trailing "--" is accepted too
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*?)(?:--(?:\s.*)?|#.*)",
                     raw_id, re.I | re.S)
    if not m:
        raise SqlError(raw_id)
    # a real first row comes first (the page shows one row)
    first = BOOKS.get(int(m.group(1)))
    if first:
        return first
    cols = split_top(m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    return [ev(c) for c in cols]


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
        return ("<html><head><title>PHP-Fusion Powered Website</title></head><body>"
                + inner + FOOTER + "</body></html>")

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path in ("/", "/index.php"):
            return self._send(200, self._page('<a href="' + BOOK_PATH + '?bookid=1">Books</a>'))
        if url.path != BOOK_PATH:
            return self._send(404, self._page("<p>Page not found.</p>"))
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        # maincore.php (6.x): eregi("\([^>]*\"?[^)]*\)") or eregi("\"") -> die()
        for vals in q.values():
            for v in vals:
                if re.search(r'\([^>]*"?[^)]*\)', v) or '"' in v:
                    return self._send(200, "")
        raw_id = q.get("bookid", ["0"])[0]
        if MODE == "reflect":
            return self._send(200, self._page("<p>No book with id " + raw_id + ".</p>"))
        try:
            row = run_query(raw_id) if VULN_MODE else BOOKS.get(intval(raw_id))
        except SqlError:
            return self._send(200, self._page(
                "You have an error in your SQL syntax; check the manual that corresponds "
                "to your MySQL server version for the right syntax to use"))
        if not row:
            return self._send(200, self._page("<p>Book not found.</p>"))
        return self._send(200, self._page(
            "<h2>" + row[2] + "</h2><p>by " + row[3] + "</p><p>" + row[4] + "</p>"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
