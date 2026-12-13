#!/usr/bin/env python3
"""Mock for CVE-2009-4570 — phpShop 0.8.1 (order_print order_id XSS, flypage product_id SQLi).

phpShop is routed through the default URI: /?page=<module>/<page>.
  page=shop/flypage        select ... from product where product_id='$product_id'   (24 columns,
                           column 6 = description, column 24 is printed too)
  page=order/order_print   prints "Order <order_id> not found" with the raw order_id
PHPSHOP_MODE:
  vuln     — both values pasted raw (SQL quote not escaped, HTML not escaped).
  xss      — only order_print is vulnerable (flypage is patched).
  patched  — addslashes()'d query value and htmlspecialchars()'d output.
  echo     — (TN) every request answers 200 and echoes the raw (decoded) request line.
  reflect  — (TN) flypage echoes the escaped request URL (the UNION is never evaluated, so the
             computed value cannot appear; the literal expression does); order_print escapes.
PHPSHOP_DIR (e.g. /phpshop) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHPSHOP_MODE", "patched")
BASE = os.environ.get("PHPSHOP_DIR", "").rstrip("/")
NCOLS = 24
PRODUCT = ["1011", "1", "0", "0", "SKU-1011", "Test widget"] + ["0"] * 17 + ["Long text"]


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


def run_query(pid):
    """Rows of "... where product_id='$pid'"."""
    s = re.sub(r"/\*.*?\*/", " ", pid, flags=re.S)
    s = re.split(r"#|--\s", s, maxsplit=1)[0]
    m = re.fullmatch(r"\s*(\d+)\s*(?:'\s*union\s+(?:all\s+)?select\s+(.*?))?\s*", s, re.I | re.S)
    if not m:
        raise SqlError("syntax")
    rows = [PRODUCT] if m.group(1) == PRODUCT[0] and m.group(2) is None else []
    if m.group(2) is not None:
        cols = split_top(m.group(2))
        if len(cols) != NCOLS:
            raise SqlError("The used SELECT statements have a different number of columns")
        rows = [[ev(c) for c in cols]]
    return rows


def flypage(rows):
    if not rows:
        return "<html><body><h3>Product not found</h3></body></html>"
    r = rows[0]
    return ("<html><body><h3>phpShop</h3><div class=desc>%s</div><div class=long>%s</div>"
            "</body></html>" % (r[5], r[23]))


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
        if MODE == "echo":
            # TN: answers every request 200 and echoes the raw (decoded) request line
            return self._send(200, "<html><body><pre>%s</pre></body></html>" % urllib.parse.unquote(self.path))
        u = urllib.parse.urlsplit(self.path)
        if u.path not in (BASE + "/", BASE + "/index.php"):
            return self._send(404, "<h1>Not Found</h1>")
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        page = q.get("page", [""])[0]
        if page == "shop/flypage":
            pid = q.get("product_id", [""])[0]
            if MODE == "vuln":
                try:
                    return self._send(200, flypage(run_query(pid)))
                except SqlError:
                    return self._send(200, flypage([]))
            if MODE == "reflect":
                return self._send(200, "<html><body>Request: %s</body></html>" % escape(self.path))
            return self._send(200, flypage([PRODUCT] if pid == PRODUCT[0] else []))
        if page == "order/order_print":
            oid = q.get("order_id", [""])[0]
            shown = oid if MODE in ("vuln", "xss") else escape(oid)
            return self._send(200, "<html><body>Order %s not found</body></html>" % shown)
        self._send(200, "<html><body><h3>phpShop</h3>Welcome</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
