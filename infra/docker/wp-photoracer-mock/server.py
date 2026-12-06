#!/usr/bin/env python3
"""Mock for CVE-2009-2122 — WordPress Photoracer plugin viewimg.php "id" SQL injection.

Vuln: wp-content/plugins/photoracer/viewimg.php pastes $_GET['id'] unquoted into a
9-column query and prints column 5 (the image caption) in the page. A tiny evaluator
emulates MySQL for a UNION SELECT row (0x hex literals, integers, a*b, CONCAT()).

PHOTORACER_MODE:
  vuln     — the query above.
  patched  — id is cast with intval() (no UNION runs).
  reflect  — (TN) the raw id value is printed, unevaluated.
PHOTORACER_DIR (e.g. /wordpress) serves the plugin under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHOTORACER_MODE", "patched")
BASE = os.environ.get("PHOTORACER_DIR", "").rstrip("/")
PATH = BASE + "/wp-content/plugins/photoracer/viewimg.php"
NCOLS = 9
ROWS = [["1", "a.jpg", "b", "c", "d", "A holiday picture", "f", "g", "h"]]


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


def run_query(idv):
    m = re.fullmatch(r"\s*(-?\d+)\s*(?:union\s+(?:all\s+)?select\s+(.*?))?\s*", idv, re.I | re.S)
    if not m:
        raise SqlError("syntax")
    rows = [r for r in ROWS if r[0] == str(int(m.group(1)))]
    if m.group(2) is not None:
        cols = split_top(m.group(2))
        if len(cols) != NCOLS:
            raise SqlError("different number of columns")
        rows = rows + [[ev(c) for c in cols]]
    return rows


def page(rows):
    if not rows:
        return "<html><body><p>Image not found.</p></body></html>"
    return ("<html><body><div class=\"photoracer\"><h2>Photoracer</h2><p>"
            + (rows[0][5] or "") + "</p></div></body></html>")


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
        if url.path != PATH:
            return self._send(404, "<h1>Not Found</h1>")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        idv = q.get("id", ["1"])[0]
        if MODE == "reflect":
            row = list(ROWS[0])
            row[5] = idv
            return self._send(200, page([row]))
        if MODE == "patched":
            m = re.match(r"\s*([+-]?\d+)", idv)
            n = str(int(m.group(1))) if m else "0"
            return self._send(200, page([r for r in ROWS if r[0] == n]))
        try:
            rows = run_query(idv)
        except SqlError:
            return self._send(200, "<html><body>You have an error in your SQL syntax</body></html>")
        return self._send(200, page(rows))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
