#!/usr/bin/env python3
"""Mock for CVE-2009-0825 — TinX/cms 3.x < 3.5.1 system/rss.php id SQL injection.

Vuln (TinX/cms 3.5): rss.php prints the XML prolog and <rss><channel>, then runs
    SELECT * FROM tinx_object_documentlists WHERE id=<id>
(id unquoted, 9 columns: id, title, category_id, display, sort_by_fieldname,
sortorder, template, rss, rss_description) and prints the row's title and
rss_description raw in the channel. A tiny expression evaluator emulates
MySQL/MariaDB for the UNION SELECT row (0x hex literals, integers, a*b, CONCAT())
and for extractvalue(1,concat(0x7e,a*b)) (XPATH syntax error: '~<product>').
"-- " / "#" comment the rest out. Any SQL error gives TSQL::error_message():
"Error: <mysql_error()><br><b>selectQuery(<query>) error</b>..." (query echoed).
TINX_COLS (default 9) changes the table's column count, so a UNION built for 9
columns errors and only the error-based probe can prove the injection.
Patched (3.5.1): a non-numeric id answers "Invalid ID" before anything else.
Reflect (TN): the raw id is echoed back unevaluated in the channel description.
TINX_DIR (e.g. /cms) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TINX_MODE", "patched")
VULN_MODE = MODE == "vuln"
BASE = os.environ.get("TINX_DIR", "").rstrip("/")
NCOLS = int(os.environ.get("TINX_COLS", "9"))
ROWS = {6: ["6", "Nyheder fra TinX.dk", "2", "10", "creation_time", "DESC", "",
            "0", "Nyheder fra TinX.dk - nu som RSS"]}
PROLOG = '<?xml version="1.0" encoding="iso-8859-1"?>\n<rss version="2.0">\n<channel>\n'
TAIL = '\n</channel>\n</rss>\n'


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
    raise SqlError("You have an error in your SQL syntax; check the manual that "
                   "corresponds to your MySQL server version for the right syntax to use")


def strip_comment(s):
    return re.sub(r"(?:--\s.*|#.*)$", "", s, flags=re.S).strip()


def run_query(raw_id):
    """Rows of SELECT * FROM tinx_object_documentlists WHERE id=<raw_id>."""
    q = strip_comment(raw_id)
    m = re.fullmatch(r"(-?\d+)", q)
    if m:
        row = ROWS.get(int(m.group(1)))
        return [row] if row else []
    m = re.fullmatch(r"(-?\d+)\s+and\s+extractvalue\(\s*1\s*,\s*(.*)\)", q, re.I | re.S)
    if m:
        raise SqlError("XPATH syntax error: '" + ev(m.group(2)) + "'")
    m = re.fullmatch(r"(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*)", q, re.I | re.S)
    if not m:
        raise SqlError("You have an error in your SQL syntax; check the manual that "
                       "corresponds to your MySQL server version for the right syntax to use")
    rows = []
    first = ROWS.get(int(m.group(1)))
    if first:
        rows.append(first)
    cols = split_top(m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    rows.append([ev(c) for c in cols])
    return rows


def channel(row):
    title = row[1] if row else ""
    desc = row[8] if row and len(row) > 8 else ""
    return ("    <title>" + title + "</title>\n    <link>http://www.example.com</link>\n"
            "    <description>" + desc + "</description>\n    <language>dk</language>\n"
            "    <pubDate>Tue, 10 Jun 2003 04:00:00 GMT</pubDate>\n"
            "    <generator>TinX/cms 3.5 (Build: 25-02-2009 / 21:00) - www.tinx.dk</generator>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        if isinstance(body, str):
            body = body.encode("latin1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path != BASE + "/system/rss.php":
            return self._send(404, "Not found", "text/html")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        raw_id = q.get("id", [""])[0]
        if MODE == "patched":
            if raw_id == "" or not re.fullmatch(r"\s*[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?", raw_id):
                return self._send(200, "Invalid ID", "text/html")
            row = ROWS.get(int(float(raw_id)))
            return self._send(200, PROLOG + channel(row) + TAIL)
        if raw_id == "":
            return self._send(200, PROLOG + "Invalid ID")
        if MODE == "reflect":
            row = ["", "TinX", "", "", "", "", "", "", "No list " + raw_id]
            return self._send(200, PROLOG + channel(row) + TAIL)
        query = "SELECT * FROM tinx_object_documentlists WHERE id=" + raw_id + " "
        try:
            rows = run_query(raw_id)
        except SqlError as e:
            return self._send(200, PROLOG + "Error: " + str(e) + "<br><b>selectQuery(" + query
                              + ") error</b>:  connected but not to table")
        # mysql_fetch_array() on the result: first row only
        return self._send(200, PROLOG + channel(rows[0] if rows else None) + TAIL)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
