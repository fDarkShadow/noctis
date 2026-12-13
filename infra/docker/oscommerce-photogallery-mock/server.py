#!/usr/bin/env python3
"""osCommerce Photo Gallery mock — gallery_process.php?edit=yes&pID=<id> SQL injection.

OSCPG_MODE:
  vuln     pID is pasted into "SELECT title, description FROM gallery WHERE id=<pID>"; a tiny evaluator
           emulates a 2-column UNION SELECT (integers, 0x hex, a*b, CONCAT(), "AS alias")
  olderr   old release: same, but the table `administrators` does not exist, so a UNION selecting from it
           answers MySQL error 1146 (and an arithmetic UNION of 2 columns is refused: wrong column count)
  patched  pID cast to an integer: the UNION never runs
  reflect  honeypot: the raw query string is printed, nothing is evaluated
OSCPG_DIR: store dir prefix (e.g. /catalog), default web root.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OSCPG_MODE", "patched")
BASE = os.environ.get("OSCPG_DIR", "").rstrip("/")
ROWS = {1: ["Sunset", "A photo of a sunset"]}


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
    e = re.sub(r"(?i)\s+as\s+\w+\s*$", "", e.strip())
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


def run_query(pid):
    m = re.fullmatch(r"\s*(-?\d+)\s*(?:union\s+select\s+(.*?))?\s*", pid, re.I | re.S)
    if not m:
        raise SqlError("syntax")
    rows = [ROWS[int(m.group(1))]] if int(m.group(1)) in ROWS else []
    if m.group(2) is not None:
        sel = m.group(2)
        if re.search(r"(?i)\sfrom\s+administrators\s*$", sel):
            if MODE == "olderr":
                raise SqlError("Table 'osc.administrators' doesn't exist")
            raise SqlError("syntax")
        cols = split_top(sel)
        if len(cols) != 2 or MODE == "olderr":
            raise SqlError("The used SELECT statements have a different number of columns")
        rows.append([ev(c) for c in cols])
    return rows


def page(rows, extra=""):
    out = "<html><head><title>Photo Gallery</title></head><body>" + extra
    for r in rows:
        out += "<h2>%s</h2><p>%s</p>" % (r[0], r[1])
    return out + "</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path != BASE + "/gallery_process.php":
            return self._send(404, "<h1>Not Found</h1>")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if MODE == "reflect":
            return self._send(200, page([], "<pre>" + url.query + "</pre>"))
        pid = q.get("pID", ["1"])[0]
        if MODE == "patched":
            m = re.match(r"\s*(-?\d+)", pid)
            n = int(m.group(1)) if m else 0
            return self._send(200, page([ROWS[n]] if n in ROWS else []))
        try:
            rows = run_query(pid)
        except SqlError as e:
            msg = str(e)
            return self._send(200, page([], "<b>1146 - %s</b>" % msg if "doesn't exist" in msg else "<b>SQL error</b>"))
        return self._send(200, page(rows))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
