#!/usr/bin/env python3
"""Mock for CVE-2009-4805 — EZ-Blog Beta 1 public/view.php storyid SQL injection.

Vuln: view.php builds  SELECT ... FROM stories WHERE id='<storyid>'  (quoted, 10 columns)
and prints the third column of the first row after "Category: ". A tiny emulation of the
UNION SELECT row: the third column expression CONCAT(0x..,a*b,0x..) / integer literal is
evaluated, "#" comments the rest out.
Patched: storyid is escaped/cast, the UNION never runs (page shows the default story).
Reflect (TN): the raw storyid is echoed back unevaluated.
EZ_DIR (e.g. /blog) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EZ_MODE", "patched")
BASE = os.environ.get("EZ_DIR", "").rstrip("/")
PATH = BASE + "/public/view.php"


def eval_expr(e):
    e = e.strip()
    if re.fullmatch(r"\d+", e):
        return e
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
        if u.path != PATH:
            return self._send(404, "Not found")
        sid = urllib.parse.parse_qs(u.query, keep_blank_values=True).get("storyid", [""])[0]
        cat = "General"
        title = "Hello world"
        if MODE == "vuln":
            m = re.match(r"^-?\d*'\s+UNION\s+ALL\s+SELECT\s+(.*?)\s*(#|--\s).*$", sid, re.I | re.S)
            if m:
                cols = []
                depth, cur = 0, ""
                for ch in m.group(1):
                    depth += (ch == "(") - (ch == ")")
                    if ch == "," and depth == 0:
                        cols.append(cur)
                        cur = ""
                    else:
                        cur += ch
                cols.append(cur)
                if len(cols) == 10:
                    cat = eval_expr(cols[2])
                    title = eval_expr(cols[1])
        elif MODE == "reflect":
            title = sid
        self._send(200, "<html><head><title>EZ-Blog</title></head><body><h1>%s</h1>"
                        "<p>Category: %s</p></body></html>" % (title, cat))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
