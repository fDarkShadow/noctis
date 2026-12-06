#!/usr/bin/env python3
"""Mock for CVE-2007-5233 — Deonix Web Template Management System 1.3 readmore id SQL injection.

Every page carries the "Powered by: deonixscripts.com" footer (both modes).
Vuln: index.php?action=readmore&id=<id> runs
    SELECT * FROM news WHERE id=<id> ORDER BY id DESC
(4 columns, id unquoted) and prints column 3. A tiny expression evaluator
emulates MySQL 5.7+/MariaDB for UNION SELECT rows (0x hex literals, integers,
a*b, CONCAT(), @@version, user()): "-- " / "#" comment the rest of the query out;
an unclosed "/*" (the trailing ORDER BY stays) or a column-count mismatch gives
the MySQL error text.
Patched: id is cast to int — the UNION is cut off and -1 matches no row.
Reflect (TN): footer present, the raw id is echoed back unevaluated.
DEONIX_DIR (e.g. /tplmgt13) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DEONIX_MODE", "patched")
VULN_MODE = MODE == "vuln"
BASE = os.environ.get("DEONIX_DIR", "").rstrip("/")
NCOLS = 4
NEWS = {1: ["1", "Welcome", "Our first template collection is online.", "1190000000"]}
FOOTER = ('<div class="footer">Powered by: <a href="http://www.deonixscripts.com" '
          'target="_blank">deonixscripts.com</a></div>')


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
        return NEWS.get(int(m.group(1)))
    # the comment must swallow the trailing " ORDER BY id DESC"
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*?)(?:--\s.*|#.*)",
                     raw_id, re.I | re.S)
    if not m:
        raise SqlError(raw_id)
    first = NEWS.get(int(m.group(1)))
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
        return ("<html><head><title>Web Template Management</title></head><body>"
                + inner + FOOTER + "</body></html>")

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path not in (BASE + "/", BASE + "/index.php"):
            return self._send(404, "Not found")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if q.get("action", [""])[0] != "readmore":
            return self._send(200, self._page(
                '<a href="index.php?action=readmore&id=1">Welcome</a>'))
        raw_id = q.get("id", ["0"])[0]
        if MODE == "reflect":
            return self._send(200, self._page("<p>No news with id " + raw_id + ".</p>"))
        try:
            row = run_query(raw_id) if VULN_MODE else NEWS.get(intval(raw_id))
        except SqlError:
            return self._send(200, self._page(
                "You have an error in your SQL syntax; check the manual that corresponds "
                "to your MySQL server version for the right syntax to use"))
        if not row:
            return self._send(200, self._page("<p>News not found.</p>"))
        return self._send(200, self._page("<h2>" + row[1] + "</h2><p>" + row[2] + "</p>"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
