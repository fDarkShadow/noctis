#!/usr/bin/env python3
"""dl_stats (Claus van Beek PHP download counter) mock — CVE-2010-1497 (XSS) / CVE-2010-1498 (SQLi).

download.php?id=X shows a download's name and description from
    SELECT * FROM downloads WHERE id=X          (DLS_COLS columns, default 5)
X is not validated in the vulnerable versions (<= 2.0); download_proc.php?id=X echoes X
raw into its HTML page.

DLS_MODE:
  vuln     id reaches the query raw (a "<n> AND 1=2 UNION SELECT c1..cN-- " payload adds a
           row built from the selected values) and download_proc.php echoes id raw.
  patched  id is cast to an integer; download_proc.php HTML-escapes it.
  reflect  download.php echoes the query string raw but never evaluates it (SQLi TN);
           download_proc.php echoes id raw (XSS TP).
DLS_COLS: column count of the downloads query (the NVT assumes 4, the advisory 5).
DLS_DIR: install prefix (default "/" = web root).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus
from mocklib import serve

MODE = os.environ.get("DLS_MODE", "patched")
COLS = int(os.environ.get("DLS_COLS", "5"))
DIR = os.environ.get("DLS_DIR", "/").rstrip("/")

ROWS = {1: ("1", "setup.zip", "Installer", "x", "y")}


def split_top(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        depth += (ch == "(") - (ch == ")")
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [c.strip() for c in out]


def mysql_value(expr):
    e = expr.strip()
    if re.fullmatch(r"-?\d+", e):
        return e
    m = re.fullmatch(r"(\d+)\s*\*\s*(\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"0x([0-9a-fA-F]{2})+", e):
        return bytes.fromhex(e[2:]).decode("latin-1")
    m = re.fullmatch(r"(?i)concat\((.*)\)", e)
    if m:
        parts = [mysql_value(p) for p in split_top(m.group(1))]
        return None if any(p is None for p in parts) else "".join(parts)
    return None


def run_query(raw):
    """Row list, or None on a syntax error, "columns" on a column-count error."""
    m = re.match(r"\s*(\d+)\s*(.*)$", raw, re.S)
    if not m:
        return None
    rows = [ROWS[int(m.group(1))]] if int(m.group(1)) in ROWS else []
    rest = m.group(2)
    if not rest.strip():
        return rows
    u = re.fullmatch(r"(?is)(?:and\s+[^u]*?\s+)?union\s+(?:all\s+)?select\s+(.*?)\s*(?:--\s.*|#.*)?", rest)
    if not u:
        return None
    cols = split_top(u.group(1))
    if len(cols) != COLS:
        return "columns"
    vals = [mysql_value(c) for c in cols]
    if any(v is None for v in vals):
        return None
    return [tuple(vals)]


def page(body):
    return ("<html><head><title>dl_stats</title></head><body>%s<hr>dl_stats</body></html>" % body)


def download(raw):
    if MODE == "patched":
        m = re.match(r"\s*(\d+)", raw)
        raw = m.group(1) if m else "0"
    if MODE == "reflect":
        return page("<p>No such download: %s</p>" % raw)
    rows = run_query(raw)
    if rows == "columns":
        return page("<p>Error: The used SELECT statements have a different number of columns</p>")
    if rows is None:
        return page("<p>Error: You have an error in your SQL syntax</p>")
    if not rows:
        return page("<p>No such download.</p>")
    r = rows[0]
    return page("<h2>Download: %s</h2><p>%s</p>" % (r[1], r[2]))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if not path.startswith(DIR + "/"):
            return self._send(404, "Not found", "text/plain")
        pg = path[len(DIR):]
        params = {}
        for kv in query.split("&"):
            k, _, v = kv.partition("=")
            params.setdefault(unquote_plus(k), unquote_plus(v))
        raw = params.get("id", "")
        if pg == "/download.php":
            return self._send(200, download(raw))
        if pg == "/download_proc.php":
            shown = html.escape(raw) if MODE == "patched" else raw
            return self._send(200, page("<p>Processing download %s</p>" % shown))
        return self._send(404, "Not found", "text/plain")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
