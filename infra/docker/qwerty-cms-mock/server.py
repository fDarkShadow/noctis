#!/usr/bin/env python3
"""Qwerty CMS mock — index.php?act=publ&id SQL injection.

QWERTY_MODE:
  vuln     id is pasted into "SELECT ... WHERE id=<id>"; a tiny evaluator emulates a 5-column
           UNION SELECT row (integers, 0x hex literals, a*b, CONCAT()), printed in the page
  patched  id is cast to an integer: the UNION never runs
  reflect  honeypot: the raw query string is printed, nothing is evaluated
QWERTY_DIR: install dir prefix (e.g. /cms), default web root.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("QWERTY_MODE", "patched")
BASE = os.environ.get("QWERTY_DIR", "").rstrip("/")
NCOLS = 5
PUBS = {1: ["1", "Welcome", "Hello", "admin", "2009-03-01"]}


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
    rows = [PUBS[int(m.group(1))]] if int(m.group(1)) in PUBS else []
    if m.group(2) is not None:
        cols = split_top(m.group(2))
        if len(cols) != NCOLS:
            raise SqlError("different number of columns")
        rows.append([ev(c) for c in cols])
    return rows


def page(rows, extra=""):
    out = "<html><head><title>Qwerty CMS</title></head><body><div id='menu'>Qwerty</div>" + extra
    for r in rows:
        out += "<div class='publ'><h2>%s</h2><p>%s</p><small>%s %s</small></div>" % (r[1], r[2], r[3], r[4])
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
        if url.path != BASE + "/index.php":
            return self._send(404, "<h1>Not Found</h1>")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if MODE == "reflect":
            return self._send(200, page([], "<pre>" + url.query + "</pre>"))
        if q.get("act", [""])[0] != "publ":
            return self._send(200, page(list(PUBS.values())))
        idv = q.get("id", ["1"])[0]
        if MODE == "patched":
            m = re.match(r"\s*(-?\d+)", idv)
            n = int(m.group(1)) if m else 0
            return self._send(200, page([PUBS[n]] if n in PUBS else []))
        try:
            rows = run_query(idv)
        except SqlError:
            return self._send(200, page([], "<p>SQL error</p>"))
        return self._send(200, page(rows))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
