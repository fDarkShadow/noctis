#!/usr/bin/env python3
"""ReviewPost PHP Pro (PHP + MySQL) mock — CVE-2004-2175.

showproduct.php splices product and showcat.php splices cat into MySQL queries:
    SELECT id,user,userid,cat,date,title,description,manu,keywords,bigimage,
           bigimage2,bigimage3,views,approved,rating FROM rp_products WHERE id=<product>
    SELECT id,catname FROM rp_categories WHERE id=<cat>
and, when a query fails, prints "MySQL error reported!" with the query text and
the MySQL error.

REVIEWPOST_MODE:
  vuln      values spliced raw, MySQL >= 5.1: a constant EXTRACTVALUE in the
            WHERE clause fails with "XPATH syntax error: '~<value>'", a stray
            quote gives the MySQL syntax error quoting what follows it.
  vuln_old  same, MySQL 5.0: no EXTRACTVALUE ("FUNCTION ... does not exist"),
            only the syntax-error branch applies.
  patched   values cast to integers (2.84): never an SQL error.
  echo      not ReviewPost: a catch-all 200 page echoing the decoded URL raw.
  generic   not ReviewPost: another PHP app with the same showcat.php /
            showproduct.php SQL injection (MySQL >= 5.1), its own table names
            and no ReviewPost branding — this CVE must not be reported.
REVIEWPOST_CONTEXT: "quoted" splices the values inside quotes (WHERE id='<v>');
  default "numeric" (WHERE id=<v>).
REVIEWPOST_DIR: install dir (default "" = web root; e.g. /reviewpost).
REVIEWPOST_FIXED: comma list of parameters (product, cat) that behave as
  patched in vuln modes — to exercise one vector at a time.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("REVIEWPOST_MODE", "patched")
BASE = os.environ.get("REVIEWPOST_DIR", "")
CONTEXT = os.environ.get("REVIEWPOST_CONTEXT", "numeric")
FIXED = {x.strip() for x in os.environ.get("REVIEWPOST_FIXED", "").lower().split(",") if x.strip()}

PAGE = """<html><head><title>{title} - ReviewPost</title></head>
<body>
<div id="content">{content}</div>
<div class="footer">Powered by: ReviewPost PHP Pro 2.5.1<br>Copyright 2003 All Enthusiast, Inc.</div>
</body></html>
"""

GENERIC_PAGE = """<html><head><title>Shop</title></head>
<body><div>{content}</div></body></html>
"""

MYSQL_SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds "
                "to your MySQL server version for the right syntax to use near '%s' at line 1")

XV = re.compile(r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", re.I)

QUERIES = {
    "product": ("SELECT id,user,userid,cat,date,title,description,manu,keywords,bigimage,"
                "bigimage2,bigimage3,views,approved,rating FROM rp_products WHERE id="),
    "cat": "SELECT id,catname FROM rp_categories WHERE id=",
}
GENERIC_QUERIES = {
    "product": "SELECT * FROM shop_items WHERE item_id=",
    "cat": "SELECT * FROM shop_groups WHERE group_id=",
}


def xv_error(m):
    if MODE == "vuln_old":
        return "FUNCTION reviewpost.extractvalue does not exist"
    # constant expression: evaluated while the query is prepared
    return "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))


def run_numeric(value):
    """Emulate MySQL on  WHERE id=<value>  (unquoted context)."""
    if re.fullmatch(r"\d+", value):
        return None
    m = XV.search(value)
    if m and re.fullmatch(r"\d+ AND extractvalue\(1,concat\(0x7e,\d+\*\d+\)\)", value, re.I):
        return xv_error(m)
    if "'" in value:
        return MYSQL_SYNTAX % value[value.index("'"):][:80]
    return MYSQL_SYNTAX % value[:80]


def run_quoted(value):
    """Emulate MySQL on  WHERE id='<value>'  (quoted context)."""
    if "'" not in value:
        return None  # the value stays a string literal
    m = XV.search(value)
    if m and re.fullmatch(r"[^']*' AND extractvalue\(1,concat\(0x7e,\d+\*\d+\)\) AND '1'='1",
                          value, re.I):
        return xv_error(m)
    rest = value[value.index("'") + 1:] + "'"
    return MYSQL_SYNTAX % rest[:80]


def db_error(query, err):
    if MODE == "generic":
        return GENERIC_PAGE.format(content="<b>Database error:</b> %s<br>\nQuery: %s\n" % (err, query))
    # ReviewPost prints the query raw (the advisories note the resulting XSS)
    return PAGE.format(title="Error", content=(
        "<b>MySQL error reported!</b><p>Query: %s<p>Result: %s<p>Database: reviewpost"
        % (query, err)))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=iso-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Server", "Apache/1.3.29 (Unix) PHP/4.3.4")
        self.send_header("X-Powered-By", "PHP/4.3.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}

        if MODE == "echo":
            self._send(200, PAGE.format(title="Index", content="<p>Requested: " + unquote(self.path) + "</p>"))
            return

        if u.path == BASE + "/showproduct.php":
            self.show("product", q.get("product", ""))
        elif u.path == BASE + "/showcat.php":
            self.show("cat", q.get("cat", ""))
        elif u.path in (BASE + "/", BASE + "/index.php"):
            page = GENERIC_PAGE if MODE == "generic" else PAGE
            self._send(200, page.format(title="Home", content='<a href="showcat.php?cat=1">Cameras</a>'))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()

    def show(self, param, val):
        vuln = MODE in ("vuln", "vuln_old", "generic") and param not in FIXED
        if vuln:
            err = run_quoted(val) if CONTEXT == "quoted" else run_numeric(val)
            if err:
                prefix = (GENERIC_QUERIES if MODE == "generic" else QUERIES)[param]
                shown = "'" + val + "'" if CONTEXT == "quoted" else val
                self._send(200, db_error(prefix + shown, err))
                return
        if MODE == "generic":
            self._send(200, GENERIC_PAGE.format(content="<p>Nothing found.</p>"))
            return
        # patched: intval() — "1'x" becomes 1, digits are looked up
        n = re.match(r"\d*", val).group(0) or "0"
        what = "Product" if param == "product" else "Category"
        self._send(200, PAGE.format(title=what, content="<h2>%s #%s</h2><p>No reviews yet.</p>"
                                    % (what, html.escape(n))))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
