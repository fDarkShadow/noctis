#!/usr/bin/env python3
"""BlindBlog 1.3.1 comment.php id SQL injection mock.

BLINDBLOG_MODE:
  vuln       id goes into a 4-column SELECT inside single quotes unescaped; the second column is printed as the Author link
  patched    id escaped
  reflector  non-BlindBlog page that echoes the raw query string (payload, not its result)
BLINDBLOG_DIR  blog folder, default "" (web root).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("BLINDBLOG_MODE", "patched")
DIR = os.environ.get("BLINDBLOG_DIR", "/blog")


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


def eval_col(c):
    if re.fullmatch(r"-?\d+", c):
        return c
    m = re.fullmatch(r"(?i)concat\((.*)\)", c)
    if not m:
        raise ValueError(c)
    res = ""
    for part in split_top(m.group(1)):
        if re.fullmatch(r"(?i)0x[0-9a-f]+", part) and len(part) % 2 == 0:
            res += bytes.fromhex(part[2:]).decode("latin-1")
        elif re.fullmatch(r"\d+\*\d+", part):
            a, b = part.split("*")
            res += str(int(a) * int(b))
        else:
            raise ValueError(part)
    return res


def run_query(v):
    """SELECT ... FROM cblog_comments WHERE id='<v>'  (4 columns, the 2nd is the author link text)"""
    v = v.strip()
    if re.fullmatch(r"-?\d+", v):
        return [("1", "Alice", "3", "4")] if v == "1" else []
    m = re.fullmatch(r"(?is)(-?\d+)'\s+union\s+all\s+select\s+(.+?)\s+from\s+cblog_users\s*(?:#.*)?", v)
    if not m:
        raise ValueError(v)
    cols = split_top(m.group(2))
    if len(cols) != 4:
        raise ValueError("columns")
    return [tuple(eval_col(c) if c.upper() != "NULL" else "" for c in cols)]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path != DIR + "/comment.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "reflector":
            self._send(200, "<html><body>Author: <a href=\"#\">anon</a><p>Your request: " + parts.query + "</p></body></html>")
            return
        value = params.get("id")
        rows = []
        if value is not None:
            if MODE != "vuln":
                value = re.sub(r"[^0-9-]", "", value) or "0"
            try:
                rows = run_query(value)
            except ValueError:
                rows = []
        if rows:
            body = "Author: <a href=\"mailto:x\">" + rows[0][1] + "</a>"
        elif value is None:
            body = "Author: <a href=\"#\">anon</a> (list of comments)"
        else:
            body = "No comment found"
        self._send(200, "<html><body>" + body + "</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
