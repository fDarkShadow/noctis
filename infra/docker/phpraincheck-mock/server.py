#!/usr/bin/env python3
"""Mock for CVE-2010-1538 — phpRAINCHECK print_raincheck.php id SQL injection.

Vuln (print_raincheck.php, phpRAINCHECK 0.1.0 source from SourceForge, no authentication):
    $id = $_GET['id'];
    $result0 = mysql_query("SELECT id, name, item, price, regprice, description, quantity,
                            date, expire FROM rainchecks WHERE id = '$id'");
    $row0 = mysql_fetch_array($result0);       // first row only, no error output
and prints, among others, "Name: <name>", "#<id> - <item>" and "-<description>".
A tiny evaluator emulates MySQL/MariaDB for a UNION SELECT row (0x hex literals,
integers, a*b, CONCAT()), with /**/ as separator and "#" / "-- " commenting out the
trailing quote. A broken query just prints empty fields (mysql_query returns false).
settings.php prints ">phpRAINCHECK - Settings<" and "Version: <v><br />".

Modes (PHPRAINCHECK_MODE):
  vuln     — the code above, Version 1.0.1
  escaped  — id escaped (magic_quotes_gpc / mysql_real_escape_string), Version 1.0.1:
             not injectable, a mitigated install (no finding)
  broken   — print_raincheck.php answers 500 (e.g. database error), Version 1.0.1:
             only the version fallback can report it (QoD 70)
  patched  — id escaped and a later version (no fixed release exists; this is what a
             hardened build would look like)
  reflect  — honeypot: the raw id value is printed as the name, never evaluated
             (Version 1.0.1, but the print page answers, so no version fallback)
PHPRAINCHECK_DIR (e.g. /rainchecks) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHPRAINCHECK_MODE", "patched")
BASE = os.environ.get("PHPRAINCHECK_DIR", "").rstrip("/")
VERSION = "1.0.2" if MODE == "patched" else "1.0.1"
NCOLS = 9
ROWS = [
    ["A100", "John Smith", "Garden hose 50ft", "19.99", "29.99", "Out of stock",
     "2", "11/02/2010", "12/02/2010"],
]
SETTINGS = ["Corner Hardware", "12 Main Street", "555-0100", "http://example.com",
            "Thank you", "", "Valid while supplies last."]
HEAD = ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN"\n'
        '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n'
        '<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">\n<head>\n'
        '<style type="text/css">\nimg\n{  border-style: none;\n}\n</style>')
NAV = ('<a href="home.php"><img src="icons/house.png" alt="">Home</a> - <a href="create_'
       'raincheck.php"><img src="icons/add.png" alt="" />Create/Issue New Raincheck</a> - '
       '<a href="tools.php"><img src="icons/wrench.png" alt="">Tools</a> - <a href="'
       'settings.php"><img src="icons/cog.png" alt="" />Settings</a><br />')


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


def where(cond, row):
    """Evaluate the WHERE tail after id = '<head>' — only AND 0 / AND 1 handled."""
    cond = cond.strip()
    if cond == "":
        return True
    m = re.fullmatch(r"(?i)and\s+(\d+)", cond)
    if m:
        return m.group(1) != "0"
    raise SqlError("syntax")


def run_query(value):
    """First row of SELECT ... WHERE id = '$value' (mysql_fetch_array)."""
    if "'" not in value:
        rows = [r for r in ROWS if r[0].lower() == value.lower()]
        return rows[0] if rows else None
    head, tail = value.split("'", 1)
    m = re.search(r"#|--\s", tail)
    if m is None:
        raise SqlError("syntax")  # the closing quote of the query is left dangling
    tail = tail[:m.start()].replace("/**/", " ")
    m = re.fullmatch(r"(.*?)\bunion\s+(?:all\s+)?select\s+(.*?)\s*", tail, re.I | re.S)
    if not m:
        rows = [r for r in ROWS if r[0].lower() == head.lower() and where(tail, r)]
        return rows[0] if rows else None
    rows = [r for r in ROWS if r[0].lower() == head.lower() and where(m.group(1), r)]
    cols = split_top(m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    rows.append([ev(c) for c in cols])
    return rows[0]


def print_page(r):
    r = r or [""] * NCOLS
    s = SETTINGS
    cells = [
        '<img src="' + s[5] + '">', s[0], s[1], s[2], s[3], r[7], "<hr />",
        "<b>Price Rain Check</b>", "Name: " + r[1], s[4], "<hr />",
        "<b>#" + r[0] + " - " + r[2] + "</b>", "&nbsp;&nbsp;-" + r[5],
        "<b>Price: $" + r[3] + "</b>", "<b>Regular Price: $" + r[4] + "</b>",
        "Quantity Requested: " + r[6], "Valid Until: " + r[8], "<hr />",
        "Rain Check Policy:", s[6],
    ]
    body = "".join('<tr><td width="305" align="center">' + c + "</td></tr>\n" for c in cells)
    return (HEAD + "\n<title>phpRAINCHECK - Print</title>\n</head>\n<body>\n<div align=\"center\">\n"
            '<table align="center">\n' + body + "</table>\n</div>\n</body>\n</html>")


def settings_page():
    return (HEAD + "\n<title>phpRAINCHECK - Settings</title>\n</head>\n<body>\n"
            "<div align=\"center\">\n<b>phpRAINCHECK - Settings</b><br />\n<b>" + SETTINGS[0]
            + "</b><br />\n<hr />\n" + NAV + "<hr />\n<b>Rain Check Settings</b><br />\n"
            "<br />\n<hr />\n<b>phpRAINCHECK Info</b><br />\n<br />\nA simple program for "
            "managing and printing rain checks for businesses or organizations. Written in "
            "PHP, using the MySQL database software.<br />\n<br />\nVersion: " + VERSION
            + "<br />\n<br />\nphpRAINCHECK is licensed under the GNU General Public License"
            "<br />\n</body>\n</html>")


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
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, '<html>\n<script type="text/javascript">\n<!--\n'
                              'window.location = "home.php"\n//-->\n</script>\n</html>')
        if url.path == BASE + "/settings.php":
            return self._send(200, settings_page())
        if url.path != BASE + "/print_raincheck.php":
            return self._send(404, "<h1>Not Found</h1>")
        if MODE == "broken":
            return self._send(500, "<h1>Internal Server Error</h1>")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        value = q.get("id", [""])[0]
        if MODE == "reflect":
            return self._send(200, print_page([value] * NCOLS))
        if MODE in ("patched", "escaped"):
            # escaped: the whole value stays one string literal
            rows = [r for r in ROWS if r[0].lower() == value.lower()]
            return self._send(200, print_page(rows[0] if rows else None))
        try:
            row = run_query(value)
        except SqlError:
            row = None  # mysql_query() false → mysql_fetch_array() warning, empty fields
        return self._send(200, print_page(row))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
