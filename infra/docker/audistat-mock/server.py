#!/usr/bin/env python3
"""Mock for AudiStat 1.3 index.php — mday SQL injection (CVE-2010-1050) and
reflected XSS (CVE-2010-1052).

The AudiStat source is no longer published (adubus.free.fr is gone); the mock follows
the public facts: the statistics page index.php is titled ">AudiStat<" / "Site
statistics" with a "> v1.3<" footer, the day view takes year / month / mday in the
query string, mday is pasted unquoted into a two-column SQL query
(EDB-11334: ?year=kaMtiEz&month=tukulesto&mday=-15+union+all+select+@@version,user()--)
and printed back unescaped in the page.

Modes (AUDISTAT_MODE):
  vuln     mday unquoted in "SELECT hour,hits FROM audistat_day WHERE year='..' AND
           month='..' AND mday=<mday> ORDER BY hour", rows listed; mday echoed raw in
           the page heading; a failed query prints "Query failed: <mysql_error()>".
           A tiny evaluator emulates MySQL for a UNION SELECT row
           (0x hex, integers, a*b, CONCAT()) and the XPATH
           error of AND extractvalue(1,concat(...)); "-- " / "#" end the query.
  patched  mday cast with intval(), every echoed value htmlspecialchars()'d.
  reflect  no SQL runs; mday echoed raw only inside a quoted href attribute value and
           escaped in the heading (attribute-only reflection, not executable).
AUDISTAT_COLS (default 2) changes the column count of the vuln query, so that a
two-column UNION fails and only the XPATH error proves the injection.
AUDISTAT_DIR (e.g. /stats) serves the application under a sub-directory.
"""
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AUDISTAT_MODE", "patched")
BASE = os.environ.get("AUDISTAT_DIR", "").rstrip("/")
NCOLS = int(os.environ.get("AUDISTAT_COLS", "2"))
ROWS = [["08", "12"], ["09", "31"], ["10", "17"]]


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


def run_query(mday):
    """... AND mday=<mday> ORDER BY hour"""
    m = re.search(r"#|--\s", mday)
    # " ORDER BY hour" follows mday: a UNION stays valid with or without a comment
    rest = mday if m is None else mday[:m.start()]
    m = re.fullmatch(r"\s*(-?\d+)\s*(.*)", rest, re.S)
    if not m:
        raise SqlError("Unknown column")
    day, tail = int(m.group(1)), m.group(2).strip()
    rows = [r for r in ROWS] if day == 1 else []
    if not tail:
        return rows
    m = re.fullmatch(r"(?i)and\s+extractvalue\(\s*1\s*,\s*(concat\(.*\))\s*\)", tail, re.S)
    if m:
        # MySQL 5.1+ constant-folds it: errors even when no row matches
        raise SqlError("XPATH syntax error: '" + ev(m.group(1)) + "'")
    m = re.fullmatch(r"(?i)union\s+(?:all\s+)?select\s+(.*)", tail, re.S)
    if not m:
        raise SqlError("syntax")
    cols = split_top(m.group(1))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    return rows + [[ev(c) for c in cols]]


def landing():
    return ("<html><head><title>AudiStat - Site statistics</title></head><body>"
            "<h1>Site statistics</h1><p>Total hits: 1234</p>"
            "<p><a href='?year=2010&amp;month=01&amp;mday=1'>Day view</a></p>"
            "<div class='footer'><a href='http://adubus.free.fr/audistat/'>AudiStat</a>"
            " v1.3</div></body></html>\n")


def day_page(head, link_mday, rows, error=None):
    out = ("<html><head><title>AudiStat - Site statistics</title></head><body>"
           "<h1>Site statistics</h1><h2>Hits for day " + head + "</h2>"
           "<p><a href=\"?year=2010&amp;month=01&amp;mday=" + link_mday + "\">refresh</a></p>")
    if error:
        out += "<p>" + error + "</p>"
    else:
        out += "<table><tr><th>Hour</th><th>Hits</th></tr>"
        for h, n in rows:
            out += "<tr><td>" + h + "</td><td>" + n + "</td></tr>"
        out += "</table>"
    out += "<div class='footer'><a href='http://adubus.free.fr/audistat/'>AudiStat</a> v1.3</div></body></html>\n"
    return out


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
        if "mday" not in q:
            return self._send(200, landing())
        mday = q["mday"][0]
        esc = html.escape(mday, quote=True)
        if MODE == "reflect":
            return self._send(200, day_page(esc, mday, ROWS))
        if MODE == "patched":
            m = re.match(r"\s*([+-]?\d+)", mday)
            day = int(m.group(1)) if m else 0
            return self._send(200, day_page(esc, str(day), ROWS if day == 1 else []))
        try:
            rows = run_query(mday)
        except SqlError as e:
            return self._send(200, day_page(mday, mday, [], "Query failed: " + str(e)))
        return self._send(200, day_page(mday, mday, rows))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
