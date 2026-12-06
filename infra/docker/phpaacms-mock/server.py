#!/usr/bin/env python3
"""Mock for phpaaCMS 0.3.1 show.php / list.php id SQL injection (CVE-2010-2719 / CVE-2010-2720).

Every page carries a "Powered by phpAA" footer (all modes).
Vuln:
  show.php?id=<id> runs  SELECT * FROM cms_article WHERE id=<id> ORDER BY id DESC
    (15 columns, id unquoted) and prints column 11 (title) and 12 (content);
    an SQL error gives a blank article page (error not shown).
  list.php?id=<id> runs  SELECT * FROM cms_class WHERE id=<id> ORDER BY id
    (6 columns, id unquoted) and prints column 3; an SQL error is printed as
    "Query error: <MySQL message>" (the EDB-14201 "161'" probe).
  A tiny expression evaluator emulates MySQL 5.7+/MariaDB: 0x hex literals,
  integers, a*b, CONCAT(), LPAD(), "N-EXTRACTVALUE(1,<str>)" (XPATH syntax error
  quoting the first 32 chars when <str> is not a valid XPath, i.e. starts with
  '~'); "-- " / "#" comment the rest of the query out.
Patched: id is cast to int (intval) — injection cut off.
Showonly: show.php vulnerable, list.php patched (per-finding CVE attribution).
Reflect (TN): footer present, the raw id is echoed back unevaluated.
PHPAA_DIR (e.g. /phpaaCMS) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHPAA_MODE", "patched")
BASE = os.environ.get("PHPAA_DIR", "").rstrip("/")
SHOW_VULN = MODE in ("vuln", "showonly")
LIST_VULN = MODE == "vuln"
ARTICLES = {1: ["1", "1", "admin", "1278230400", "0", "1", "0", "", "", "",
                "Welcome to phpAA", "Our site is online.", "", "0", "1"]}
CLASSES = {1: ["1", "0", "News", "1", "0", "1"]}
FOOTER = ('<div id="footer">Powered by <a href="http://www.phpaa.cn" '
          'target="_blank">phpAA</a> CMS 0.3.1 UTF-8</div>')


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
    m = re.fullmatch(r"(?i)lpad\((.*)\)", e, re.S)
    if m:
        args = split_top(m.group(1))
        if len(args) != 3:
            raise SqlError("lpad")
        s, n, pad = ev(args[0]), int(ev(args[1])), ev(args[2])
        if len(s) >= n:
            return s[:n]
        fill = (pad * n)[: n - len(s)]
        return fill + s
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", e)
    if m and len(m.group(1)) % 2 == 0:
        return bytes.fromhex(m.group(1)).decode("latin1")
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"-?\d+", e):
        return e
    raise SqlError("You have an error in your SQL syntax; check the manual that "
                   "corresponds to your MySQL server version for the right syntax to use")


def run_query(raw_id, table, ncols):
    m = re.fullmatch(r"\s*(-?\d+)\s*", raw_id)
    if m:
        return table.get(int(m.group(1)))
    m = re.fullmatch(r"\s*(-?\d+)\s*-\s*extractvalue\((.*)\)\s*", raw_id, re.I | re.S)
    if m:
        args = split_top(m.group(2))
        if len(args) != 2:
            raise SqlError("Incorrect parameter count in the call to native function 'extractvalue'")
        xp = ev(args[1])
        if xp.startswith("~"):
            raise SqlError("XPATH syntax error: '" + xp[:32] + "'")
        return None
    # the comment must swallow the trailing ORDER BY
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*?)(?:--\s.*|#.*)",
                     raw_id, re.I | re.S)
    if not m:
        raise SqlError("You have an error in your SQL syntax; check the manual that "
                       "corresponds to your MySQL server version for the right syntax to use")
    first = table.get(int(m.group(1)))
    if first:
        return first
    cols = split_top(m.group(2))
    if len(cols) != ncols:
        raise SqlError("The used SELECT statements have a different number of columns")
    return [ev(c) for c in cols]


def intval(s):
    m = re.match(r"\s*(-?\d+)", s)
    return int(m.group(1)) if m else 0


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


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

    def _page(self, inner):
        return ("<html><head><title>phpAA CMS</title></head><body>"
                + inner + FOOTER + "</body></html>")

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        raw_id = q.get("id", ["0"])[0]
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, self._page(
                '<ul><li><a href="list.php?id=1">News</a></li>'
                '<li><a href="show.php?id=1">Welcome to phpAA</a></li></ul>'))
        if url.path == BASE + "/show.php":
            if MODE == "reflect":
                return self._send(200, self._page("<p>Article " + raw_id + " not found.</p>"))
            try:
                row = run_query(raw_id, ARTICLES, 15) if SHOW_VULN else ARTICLES.get(intval(raw_id))
            except SqlError:
                row = None
            if not row:
                return self._send(200, self._page("<div class=\"article\"></div>"))
            return self._send(200, self._page(
                "<h1>" + row[10] + "</h1><div class=\"article\">" + row[11] + "</div>"))
        if url.path == BASE + "/list.php":
            if MODE == "reflect":
                return self._send(200, self._page("<p>Class " + raw_id + " is empty.</p>"))
            try:
                row = run_query(raw_id, CLASSES, 6) if LIST_VULN else CLASSES.get(intval(raw_id))
            except SqlError as e:
                return self._send(200, "Query error: " + esc(str(e)))
            if not row:
                return self._send(200, self._page("<p>No articles.</p>"))
            return self._send(200, self._page("<h2>" + row[2] + "</h2><ul></ul>"))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
