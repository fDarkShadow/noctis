#!/usr/bin/env python3
"""UAEPD Shopping Cart mock — products.php 'cat_id' / 'p_id' SQL injection
(CVE-2014-1618).

The vulnerable store pastes the raw cat_id / p_id GET values into
    SELECT * FROM products WHERE cat_id=<cat_id>
    SELECT * FROM products WHERE id=<p_id>
and prints mysql_error() when the query fails. Every page ends with the
"Powered by UAE<b>PD</b>" footer linking to www.uaepd.net.

The SQL engine is emulated: a plain integer lists the products; parentheses
must balance; only these injected forms are evaluated, the rest gives a MySQL
syntax error quoting the input:
  <n> AND extractvalue(1,concat(0x7e,(SELECT <a>*<b>)))
      -> XPATH syntax error: '~<a*b>'           (MySQL 5.1+ / MariaDB)
  <n> AND|OR (SELECT 1 FROM (SELECT COUNT(*),CONCAT((SELECT <a>*<b>),0x3a,
      FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)
      -> Duplicate entry '<a*b>:1' for key 'group_key'   (MySQL 5.0: for key 1)
      (on the p_id primary-key lookup only the OR form errors, like MySQL)

Modes (UAEPD_MODE):
  vuln      cat_id and p_id injectable, MySQL 5.1+ (EXTRACTVALUE available).
  mysql50   both injectable, MySQL 5.0: no EXTRACTVALUE, old "for key 1".
  pid       only p_id injectable (cat_id cast to int), MySQL 5.1+.
  pid50     only p_id injectable, MySQL 5.0 (no EXTRACTVALUE).
  patched   both cast to integers (no SQL error ever).
  reflect   honeypot: store pages that print a fake XPath / duplicate-key
            error quoting the raw parameter, without evaluating anything.
UAEPD_DIR (default "") is the install directory, e.g. "/shop".
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("UAEPD_MODE", "patched")
BASE = os.environ.get("UAEPD_DIR", "").rstrip("/")

PRODUCTS = [(1, 4, "Abaya"), (2, 4, "Oud perfume"), (3, 5, "Dates box")]

PAGE = """<html dir="rtl">
<head><meta charset="utf-8"><title>{title}</title></head>
<body>
<div id="content">
{body}
</div>
<div class="footer">&copy; 2013 &mdash; Powered by <a href="http://www.uaepd.net" target="_blank">UAE<b>PD</b></a></div>
</body>
</html>
"""

XPATH = re.compile(
    r"^\d+\s+and\s+extractvalue\(\s*1\s*,\s*concat\(\s*0x7e\s*,\s*\(\s*select\s+(\d+)\s*\*\s*(\d+)\s*\)\s*\)\s*\)$",
    re.I)
DUPKEY = re.compile(
    r"^\d+\s+(and|or)\s+\(\s*select\s+1\s+from\s+\(\s*select\s+count\(\*\)\s*,\s*concat\(\s*\(\s*select\s+(\d+)\s*\*\s*(\d+)\s*\)\s*,\s*0x3a\s*,\s*floor\(\s*rand\(\s*0\s*\)\s*\*\s*2\s*\)\s*\)\s*x\s+from\s+information_schema\.tables\s+group\s+by\s+x\s*\)\s*a\s*\)$",
    re.I)


class SqlError(Exception):
    pass


def run_query(col, raw, mysql50):
    """Emulate SELECT * FROM products WHERE <col>=<raw>."""
    v = raw.strip()
    if re.fullmatch(r"-?\d+", v):
        return [p for p in PRODUCTS if (p[0] if col == "id" else p[1]) == int(v)]
    if v.count("(") != v.count(")"):
        raise SqlError("You have an error in your SQL syntax; check the manual that "
                       "corresponds to your MySQL server version for the right syntax "
                       "to use near '%s' at line 1" % raw[-40:])
    m = XPATH.match(v)
    if m:
        if mysql50:
            raise SqlError("FUNCTION uaepd.extractvalue does not exist")
        raise SqlError("XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2))))
    m = DUPKEY.match(v)
    if m and not (col == "id" and m.group(1).lower() == "and"):
        # id is the primary key: "id=<missing> AND (...)" never runs the
        # derived table (no row), so only the OR form raises the error.
        key = "1" if mysql50 else "'group_key'"
        raise SqlError("Duplicate entry '%d:1' for key %s" % (int(m.group(2)) * int(m.group(3)), key))
    raise SqlError("You have an error in your SQL syntax; check the manual that "
                   "corresponds to your MySQL server version for the right syntax "
                   "to use near '%s' at line 1" % raw[:40])


def to_int(s):
    m = re.match(r"\s*(-?\d+)", s)
    return m.group(1) if m else "0"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def products(self, query):
        params = dict(parse_qsl(query, keep_blank_values=True))
        out = []
        for param, col in (("cat_id", "cat_id"), ("p_id", "id")):
            if param not in params:
                continue
            raw = params[param]
            injectable = MODE in ("vuln", "mysql50") or (MODE in ("pid", "pid50") and param == "p_id")
            if MODE == "reflect":
                # Fake errors quoting the raw value; nothing is evaluated.
                out.append("XPATH syntax error: '~%s'<br>Duplicate entry '%s:1' for key 'group_key'"
                           % (html.escape(raw), html.escape(raw)))
                continue
            if not injectable:
                raw = to_int(raw)
            try:
                rows = run_query(col, raw, MODE in ("mysql50", "pid50"))
                out.extend('<div class="product">%s</div>' % html.escape(r[2]) for r in rows)
            except SqlError as e:
                out.append(str(e))
        if not out:
            out = ['<a href="products.php?cat_id=4">Abayas</a> | <a href="products.php?cat_id=5">Food</a>']
        return PAGE.format(title="Products", body="\n".join(out))

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == BASE + "/products.php":
            self._send(200, self.products(u.query))
        elif u.path in (BASE + "/", BASE + "/index.php"):
            self._send(200, PAGE.format(title="Home", body='<a href="products.php">Products</a>'))
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
