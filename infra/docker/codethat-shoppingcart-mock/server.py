#!/usr/bin/env python3
"""CodeThat ShoppingCart mock — catalog.php id SQL injection + XSS
(CVE-2005-1594, CVE-2005-1593).

Emulates catalog.php?action=category_show&id=<id>, which appends `id` unquoted
to the category listing query
    select id from products P, category_products CP
      where P.id=CP.product_id and CP.category_id=<id> order by P.name
and, when the query fails, prints the database error followed by the query
text, unescaped. Query outcome follows MySQL 4.1+ / MariaDB:
  - `N and 1=IF(a+b=s,1,(SELECT 1 UNION SELECT 2))` fails ("Subquery returns
    more than 1 row") whenever a+b != s;
  - a plain number is valid; anything else (quote, `">`...) is a syntax error.

SHOPPINGCART_MODE:
  vuln          CodeThat ShoppingCart 1.3.1.
  vuln_mysql40  same code on MySQL 4.0 (no subqueries): every IF/UNION request
                fails too, so the boolean proof cannot conclude — the quote +
                control branch (QoD 75) carries the SQLi detection.
  vuln_magicquotes  same code with magic_quotes_gpc on (PHP 4 default): ' " \
                are backslash-escaped before the query, so `id=N'` echoes
                `category_id=N\\'`; the quote-free boolean proof still works.
  vuln_escaped  the injection is there but the error page HTML-escapes the
                query — SQLi findings only, no XSS finding.
  alwaysquery   not vulnerable: a debug build that prints the query text
                (escaped, intval'd id) on every request, control included —
                must stay clean.
  patched       id cast to an integer before it reaches the query.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("SHOPPINGCART_MODE", "patched")
PAGES = {"/catalog.php", "/shoppingcart/catalog.php"}

BOOL_RE = re.compile(r"^(\d+) and 1=IF\((\d+)\+(\d+)=(\d+),1,\(SELECT 1 UNION SELECT 2\)\)$", re.I)
QUERY = ("select id from products P, category_products CP where P.id=CP.product_id "
         "and CP.category_id={id} order by P.name")

HEAD = ("<html><head><title>CodeThat ShoppingCart</title>"
        "<link rel=stylesheet href='css/shop.css'></head><body>\n"
        "<table width=100%><tr><td class=title>Catalog</td></tr></table>\n")
FOOT = "<hr><small>Powered by CodeThat ShoppingCart 1.3.1</small></body></html>\n"


def query_error(id_):
    """MySQL error text for `... category_id=<id> ...`, None when valid."""
    if re.fullmatch(r"\d+", id_):
        return None
    m = BOOL_RE.match(id_)
    if m:
        if MODE == "vuln_mysql40":
            return "You have an error in your SQL syntax near 'SELECT 1 UNION SELECT 2))'"
        if int(m.group(2)) + int(m.group(3)) != int(m.group(4)):
            return "Subquery returns more than 1 row"
        return None
    return "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"


def intval(s):
    m = re.match(r"\s*([+-]?\d+)", s)
    return int(m.group(1)) if m else 0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path not in PAGES:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        qs = parse_qs(url.query, keep_blank_values=True)
        id_ = qs.get("id", ["0"])[0]
        if MODE == "vuln_magicquotes":
            id_ = re.sub(r"([\\'\"])", r"\\\1", id_)
        out = [HEAD]
        if MODE in ("patched", "alwaysquery"):
            id_ = str(intval(id_))
            if MODE == "alwaysquery":
                out.append("<!-- debug --><pre>%s</pre>\n" % html.escape(QUERY.format(id=id_), quote=False))
            out.append("<p>No products in this category.</p>\n")
        else:
            err = query_error(id_)
            if err is None:
                out.append("<p>No products in this category.</p>\n")
            else:
                q = QUERY.format(id=id_)
                if MODE == "vuln_escaped":
                    q = html.escape(q, quote=False)  # htmlspecialchars ENT_COMPAT: quotes kept
                out.append("<b>Database error:</b> %s<br>\n<b>Query:</b> %s<br>\n" % (err, q))
        out.append(FOOT)
        self._send(200, "".join(out))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
