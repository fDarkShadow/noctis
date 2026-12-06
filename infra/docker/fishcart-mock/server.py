#!/usr/bin/env python3
"""FishCart mock — CVE-2005-1487 (upstnt.php cartid SQL injection).

Emulates upstnt.php?zid=1&lid=1&cartid=<c>, which puts `cartid` unescaped into
    select sku,qty from <prefix>oline where orderid='<c>'
and, when the query fails, prints FishCart's PHPLib halt page:
    <b>Database error:</b> Invalid SQL: <query><br>
    <b>MySQL Error</b>: <errno> (<error>)<br>
    Session halted.
Query outcomes reproduced on MariaDB 10.11 (empty and populated tables):
  - `R' AND IF(a+b=s,1,(SELECT 1 UNION SELECT 2)) AND '1` fails ("Subquery
    returns more than 1 row") whenever a+b != s, and is valid otherwise;
  - a balanced quoted string (quotes doubled) is valid, a stray quote is a
    syntax error.

FISHCART_MODE:
  vuln         FishCart 3.1 on MySQL 4.1+ — boolean branch (QoD 97).
  vuln_mysql40 FishCart 3.1 on MySQL 4.0 (no subqueries: any SELECT inside the
               value is a syntax error) — quote branch (QoD 75).
  anyerror     not vulnerable: prints the database error whenever cartid holds
               a quote, doubled or not — must stay clean.
  alwayserror  not vulnerable: a broken install whose page always prints the
               database error, control included — must stay clean.
  patched      cartid escaped (addslashes) — every query is valid, clean.
FISHCART_PREFIX: table prefix (default "mwest"; the vendor demo used "cvsdemo31").
FISHCART_REDIRECT=1: a successful query answers 302 to the cart page (a query
  error still halts with the 200 error page).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("FISHCART_MODE", "patched")
PREFIX = os.environ.get("FISHCART_PREFIX", "mwest")
REDIRECT = os.environ.get("FISHCART_REDIRECT", "") == "1"
PAGES = {"/upstnt.php", "/fishcart/upstnt.php", "/demo31/upstnt.php"}

BOOL_RE = re.compile(
    r"^\d*' AND IF\((\d+)\+(\d+)=(\d+),1,\(SELECT 1 UNION SELECT 2\)\) AND '1$", re.I)

PAGE = ("<html><head><title>FishCart - Order Status</title></head><body>\n"
        "<table width=\"100%\"><tr><td>Your order has been updated.</td></tr></table>\n"
        "<p><a href=\"display.php?zid=1&lid=1\">Continue shopping</a></p>\n"
        "<p><small>Powered by FishCart</small></p></body></html>\n")


def balanced(value):
    """True when the value is a valid SQL string body (every quote doubled)."""
    return "'" not in value.replace("''", "")


def query_error(cartid):
    """(errno, MySQL error) for the order-lines query, or None when valid."""
    if MODE == "alwayserror":
        return 1146, "Table 'fishcart.%soline' doesn't exist" % PREFIX
    if MODE == "patched" or "'" not in cartid:
        return None
    if MODE == "anyerror":
        return 1064, "You have an error in your SQL syntax near '%s' at line 1" % cartid[:40]
    if balanced(cartid):
        return None
    m = BOOL_RE.match(cartid)
    if m and MODE == "vuln":
        if int(m.group(1)) + int(m.group(2)) != int(m.group(3)):
            return 1242, "Subquery returns more than 1 row"
        return None
    return 1064, "You have an error in your SQL syntax near '%s'' at line 1" % cartid.split("'", 1)[1][:40]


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
        cartid = parse_qs(url.query, keep_blank_values=True).get("cartid", [""])[0]
        err = query_error(cartid)
        if err is None and REDIRECT:
            self.send_response(302)
            self.send_header("Location", "display.php?zid=1&lid=1")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if err is None:
            self._send(200, PAGE)
            return
        query = "select sku,qty from %soline where orderid='%s'" % (PREFIX, cartid)
        self._send(200, "<html><body></td></tr></table><b>Database error:</b> Invalid SQL: %s<br>\n"
                        "<b>MySQL Error</b>: %d (%s)<br>\nSession halted."
                   % (html.escape(query, quote=False), err[0], html.escape(err[1], quote=False)))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
