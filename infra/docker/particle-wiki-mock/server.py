#!/usr/bin/env python3
"""Mock for CVE-2006-2861 — Particle Wiki index.php "version" SQL injection.

Vuln (index.php, Particle Wiki 1.0.2 and earlier, no authentication). The source is no
longer published; the shape follows the public advisory (EDB-1878): the version value is
pasted unquoted into a 6-column SELECT, the query goes on after it, and column 6 (the
revision text) is printed with column 3 (the page title) as heading —
    $res = mysql_query("SELECT * FROM pwiki_versions WHERE id=$version ORDER BY id DESC");
    $row = mysql_fetch_array($res);
    echo "<h1>" . $row[2] . "</h1><div class=\"content\">" . $row[5] . "</div>";
A tiny evaluator emulates MySQL/MariaDB for a UNION [ALL] SELECT row (0x hex literals,
integers, a*b, CONCAT()); "/**/", "-- " and "#" comments are honoured, an unclosed "/*"
is a syntax error (the query continues after the parameter, as on current MariaDB/MySQL).

PWIKI_MODE:
  vuln     — the query above.
  patched  — version is cast with intval() (hardened install). The UNION never runs.
  reflect  — (TN) the raw version value is printed in the page heading, unevaluated.
PWIKI_STRICT=1 (vuln) — a returned row whose id column is not numeric is skipped (as by a
             page that re-reads the revision by id): only the advisory's 1,1,1,1,1,<x>
             shape reaches the page.
PWIKI_DIR (e.g. /wiki) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PWIKI_MODE", "patched")
BASE = os.environ.get("PWIKI_DIR", "").rstrip("/")
STRICT = os.environ.get("PWIKI_STRICT", "") == "1"
NCOLS = 6
# id, page_id, title, author, date, text
VERSIONS = [
    ["1", "1", "HomePage", "admin", "1149000000", "Welcome to Particle Wiki."],
    ["2", "1", "HomePage", "admin", "1149100000", "Welcome to our wiki. Edit this page to start."],
]

TOP = ("<html>\n<head>\n<title>Particle Wiki</title>\n"
       "<link rel=\"stylesheet\" href=\"style.css\" type=\"text/css\">\n</head>\n<body>\n"
       "<div id=\"nav\"><a href=\"index.php\">HomePage</a> | <a href=\"index.php?action=recent\">"
       "Recent changes</a> | <a href=\"index.php?action=login\">Login</a></div>\n")
BOTTOM = "\n<div id=\"footer\">Powered by Particle Wiki 1.0.2</div>\n</body>\n</html>\n"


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


def run_query(v):
    """Rows of "SELECT * FROM pwiki_versions WHERE id=$version ORDER BY id DESC"."""
    if "/*" in re.sub(r"/\*.*?\*/", " ", v, flags=re.S):
        raise SqlError("syntax")
    s = re.sub(r"/\*.*?\*/", " ", v, flags=re.S)
    cut = re.split(r"#|--\s", s, maxsplit=1)
    s = cut[0]
    m = re.fullmatch(r"\s*(-?\d+)\s*(?:union\s+(?:all\s+)?select\s+(.*?))?\s*", s, re.I | re.S)
    if not m:
        raise SqlError("syntax")
    rows = [r for r in VERSIONS if r[0] == str(int(m.group(1)))]
    if m.group(2) is not None:
        cols = split_top(m.group(2))
        if len(cols) != NCOLS:
            raise SqlError("The used SELECT statements have a different number of columns")
        rows = rows + [[ev(c) for c in cols]]
    return rows


def php_intval(v):
    m = re.match(r"\s*([+-]?\d+)", v)
    return int(m.group(1)) if m else 0


FETCH_WARN = ("<br />\n<b>Warning</b>:  mysql_fetch_array(): supplied argument is not a "
              "valid MySQL result resource in <b>/var/www/wiki/index.php</b> "
              "on line <b>87</b><br />\n")


def render(rows, warn="", heading=None):
    if not rows:
        return TOP + warn + "<h1></h1><div class=\"content\"></div>" + BOTTOM
    row = rows[0]
    title = row[2] if heading is None else heading
    return TOP + "<h1>" + (title or "") + "</h1><div class=\"content\">" + (row[5] or "") + "</div>" + BOTTOM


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
        if url.path not in (BASE + "/", BASE + "/index.php"):
            return self._send(404, "<h1>Not Found</h1>")
        if "version" not in q:
            return self._send(200, render([VERSIONS[-1]]))
        v = q["version"][0]
        if MODE == "reflect":
            return self._send(200, render([VERSIONS[-1]], heading="Version " + v))
        if MODE == "patched":
            n = str(php_intval(v))
            return self._send(200, render([r for r in VERSIONS if r[0] == n]))
        try:
            rows = run_query(v)
        except SqlError:
            return self._send(200, render([], FETCH_WARN))
        if STRICT:
            rows = [r for r in rows if re.fullmatch(r"-?\d+", r[0])]
        return self._send(200, render(rows))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
