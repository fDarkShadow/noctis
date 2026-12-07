#!/usr/bin/env python3
"""Mock for CVE-2009-0730 — Joomla!/Mambo gigCalendar component gigcal_bands_id SQL injection.

Vuln: the details task builds  SELECT ... FROM jos_gigcal_bands WHERE id='<gigcal_bands_id>'
(13 columns) and prints columns 6 and 7 of the first row. A tiny emulation of the UNION
SELECT row: CONCAT(0x..,a*b,0x..) / integer literals / NULL are evaluated, "#" comments
the rest out.
Patched: the id is cast/escaped, the UNION never runs (default band page).
Reflect (TN): the raw id is echoed back unevaluated.
GIG_DIR (e.g. /joomla) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GIG_MODE", "patched")
BASE = os.environ.get("GIG_DIR", "").rstrip("/")
PATH = BASE + "/index.php"


def eval_expr(e):
    e = e.strip()
    if re.fullmatch(r"\d+", e):
        return e
    if e.upper() == "NULL":
        return ""
    m = re.fullmatch(r"CONCAT\((.*)\)", e, re.I)
    if m:
        out = ""
        for part in m.group(1).split(","):
            part = part.strip()
            if re.fullmatch(r"0x[0-9a-fA-F]+", part):
                out += bytes.fromhex(part[2:]).decode()
            else:
                m2 = re.fullmatch(r"(\d+)\*(\d+)", part)
                out += str(int(m2.group(1)) * int(m2.group(2))) if m2 else part
        return out
    return e


def split_cols(s):
    cols, depth, cur = [], 0, ""
    for ch in s:
        depth += (ch == "(") - (ch == ")")
        if ch == "," and depth == 0:
            cols.append(cur)
            cur = ""
        else:
            cur += ch
    cols.append(cur)
    return cols


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if u.path != PATH or q.get("option", [""])[0] != "com_gigcal":
            return self._send(404, "Not found")
        bid = q.get("gigcal_bands_id", [""])[0]
        name, info = "Example Band", "Booking info"
        if MODE == "vuln":
            m = re.match(r"^-?\d*'\s+UNION\s+ALL\s+SELECT\s+(.*?)\s*(#|--\s).*$", bid, re.I | re.S)
            if m:
                cols = split_cols(m.group(1))
                if len(cols) == 13:
                    name, info = eval_expr(cols[5]), eval_expr(cols[6])
        elif MODE == "reflect":
            name = bid
        self._send(200, "<html><head><title>gigCalendar</title></head><body><h2>%s</h2>"
                        "<p>%s</p></body></html>" % (name, info))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
