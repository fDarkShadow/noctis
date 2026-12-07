#!/usr/bin/env python3
"""Bloggeruniverse 2 Beta mock — CVE-2009-5090.

editcomments.php?id= is put, unquoted, into a SELECT of BLOGGERUNIVERSE_COLS
(default 8) columns; column 7 is printed in the comment form. SQL is emulated:
an integer id shows a comment; "<n> union all select c1,..,ck-- -" with k equal
to the column count shows the UNION row (CONCAT(0x..,a*b,0x..) and a*b
evaluated); anything else is a hidden SQL error (empty page).

BLOGGERUNIVERSE_MODE:
  vuln       injectable as above.
  patched    id cast to an integer.
  reflector  not Bloggeruniverse: catch-all 200 page echoing the raw URL.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("BLOGGERUNIVERSE_MODE", "patched")
COLS = int(os.environ.get("BLOGGERUNIVERSE_COLS", "8"))
UNION_RE = re.compile(r"^-?\d+ union all select (.+?)-- -$", re.I | re.S)


def split_cols(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        depth += (ch == "(") - (ch == ")")
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    out.append(cur.strip())
    return out


def eval_col(c):
    m = re.fullmatch(r"concat\((.*)\)", c, re.I)
    if m:
        return "".join(eval_col(x) for x in split_cols(m.group(1)))
    if re.fullmatch(r"0x[0-9a-f]+", c, re.I):
        return bytes.fromhex(c[2:]).decode("latin-1")
    m = re.fullmatch(r"(\d+)\*(\d+)", c)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"\d+", c):
        return c
    raise ValueError(c)


def page(body):
    return ("<html><head><title>Bloggeruniverse</title></head><body>" + body +
            "<div>CopyRight &copy; 2009 Bloggeruniverse</div></body></html>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "reflector":
            return self._send(200, "<html>Page %s not found</html>" % unquote(self.path))
        if u.path in ("/index.php", "/"):
            return self._send(200, page("<h1>My blog</h1>"))
        if u.path != "/editcomments.php":
            return self._send(404, "Not found")
        raw = unquote(parse_qs(u.query, keep_blank_values=True).get("id", [""])[0]).strip()
        if MODE != "vuln":
            raw = str(int(re.match(r"-?\d+", raw).group(0))) if re.match(r"-?\d+", raw) else "0"
        if re.fullmatch(r"\d+", raw):
            return self._send(200, page("<form><textarea>Comment %s</textarea></form>" % raw))
        m = UNION_RE.match(raw)
        if m:
            cols = split_cols(m.group(1))
            if len(cols) == COLS:
                try:
                    val = eval_col(cols[6])
                except ValueError:
                    val = ""
                return self._send(200, page("<form><textarea>%s</textarea></form>" % val))
        self._send(200, page(""))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
