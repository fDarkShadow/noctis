#!/usr/bin/env python3
"""Mock for CVE-2010-1498 — dl_stats 2.0 download.php id SQL injection.

download.php runs   select ... from files where id=$id   (unquoted, 5 columns, column 5 printed).
DLSTATS_MODE:
  vuln     — id pasted raw into the query.
  patched  — id cast to an integer.
  reflect  — (TN) page echoes the escaped request URL (UNION never evaluated; the literal
             expression appears, the computed value cannot).
DLSTATS_DIR (default /dl_stats) is the install directory.

CVE-2010-1497 (download_proc.php id reflected XSS) uses the same image:
  vuln     — download_proc.php prints id unescaped.
  patched  — download_proc.php prints id HTML-escaped.
  echo     — (TN) every path prints the unescaped request query, like a reflector.
  dropwit  — (TN) download_proc.php prints id unescaped, every other path drops the
             connection without a reply (the feed's control request never answers).
"""
import os
import re
import urllib.parse
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DLSTATS_MODE", "patched")
BASE = os.environ.get("DLSTATS_DIR", "/dl_stats").rstrip("/")
NCOLS = 5
FILE = ["2", "readme.txt", "0", "0", "readme.txt"]


class SqlError(Exception):
    pass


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
    return [x.strip() for x in out]


def ev(e):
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


def run_query(raw):
    s = re.sub(r"/\*.*?\*/", " ", raw, flags=re.S)
    s = re.split(r"#|--\s", s, maxsplit=1)[0]
    m = re.fullmatch(r"\s*(\d+)\s*(?:and\s+1\s*=\s*2\s+union\s+(?:all\s+)?select\s+(.*?))?\s*", s, re.I | re.S)
    if not m:
        raise SqlError("syntax")
    if m.group(2) is None:
        return [FILE] if m.group(1) == FILE[0] else []
    cols = split_top(m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("different number of columns")
    return [[ev(c) for c in cols]]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html><body>Error for %s</body></html>" % urllib.parse.unquote(u.query))
        if u.path == BASE + "/download_proc.php":
            xid = urllib.parse.parse_qs(u.query, keep_blank_values=True).get("id", [""])[0]
            shown = escape(xid) if MODE in ("patched", "reflect") else xid
            return self._send(200, "<html><body><h3>dl_stats</h3>Download %s not found</body></html>" % shown)
        if MODE == "dropwit":
            self.close_connection = True
            return
        if u.path != BASE + "/download.php":
            return self._send(404, "Not found")
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        raw = q.get("id", [""])[0]
        if MODE == "reflect":
            return self._send(200, "<html><body>Error for %s</body></html>" % escape(self.path))
        if MODE == "patched":
            m = re.match(r"\s*(\d+)", raw)
            rows = [FILE] if m and m.group(1) == FILE[0] else []
        else:
            try:
                rows = run_query(raw)
            except SqlError:
                return self._send(200, "<html><body>Query failed</body></html>")
        if not rows:
            return self._send(200, "<html><body>File not found</body></html>")
        self._send(200, "<html><body><h3>dl_stats</h3><div class=f>%s</div></body></html>" % rows[0][4])

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
