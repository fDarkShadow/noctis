#!/usr/bin/env python3
"""Cyberstrong eShop 4.2 mock — CVE-2003-0509 (ProductCode SQL injection).

ESHOP_MODE=vuln     ProductCode is concatenated into
                    "SELECT ... WHERE ProductCode='<x>' ORDER BY TypeID".
ESHOP_MODE=patched  quotes are doubled (escaped) → no SQL error.
ESHOP_DB=mssql      (default) emulates SQL Server: an unbalanced quote gives
                    the "Unclosed quotation mark" error, and
                    CONVERT(int,'<m>'+CAST(<a>*<b> AS varchar(20))) gives the
                    varchar→int conversion error quoting '<m><a*b>'.
ESHOP_DB=access     emulates an Access back end: CONVERT is an undefined
                    function, so only the NASL quote-error branch applies.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("ESHOP_MODE", "patched") == "vuln"
DB = os.environ.get("ESHOP_DB", "mssql")
PAGES = {"/20review.asp", "/10expand.asp", "/10browse.asp"}
DIRS = {"", "/eshop"}

ODBC = "Microsoft OLE DB Provider for ODBC Drivers"

CONVERT_RE = re.compile(
    r"^[^']*' AND 1=CONVERT\(int,'([A-Za-z0-9]+)'\+CAST\((\d+)\*(\d+) AS varchar\(20\)\)\)--$"
)


def page(inner):
    return ("<html><head><title>CyberStrong eShop</title></head><body>"
            "<h2>Product Reviews</h2>" + inner + "</body></html>")


def odbc_error(code, msg, script):
    return page(
        "<font face=\"Arial\" size=2><p>%s</font> <font face=\"Arial\" size=2>error '%s'</font>"
        "<p><font face=\"Arial\" size=2>%s</font><p><font face=\"Arial\" size=2>%s, line 42</font>"
        % (ODBC, code, msg, script))


def run_query(code, script):
    """Return the page body for ProductCode=<code> as the vuln build renders it."""
    sql_value = code  # concatenated verbatim
    m = CONVERT_RE.match(sql_value)
    if m:
        if DB == "access":
            return 500, odbc_error(
                "80004005",
                "[Microsoft][ODBC Microsoft Access Driver] Undefined function 'CONVERT' in expression.",
                script)
        value = m.group(1) + str(int(m.group(2)) * int(m.group(3)))
        return 500, odbc_error(
            "80040e07",
            "[Microsoft][ODBC SQL Server Driver][SQL Server]Syntax error converting the "
            "varchar value '%s' to a column of data type int." % value,
            script)
    if sql_value.count("'") % 2 == 1:
        if DB == "access":
            msg = ("[Microsoft][ODBC Microsoft Access Driver] Syntax error in string in query "
                   "expression 'ProductCode='%s' ORDER BY TypeID'." % sql_value)
        else:
            msg = ("[Microsoft][ODBC SQL Server Driver][SQL Server]Unclosed quotation mark "
                   "before the character string '%s' ORDER BY TypeID'." % sql_value)
        return 500, odbc_error("80040e14", msg, script)
    return 200, page("<p>No reviews yet for this product.</p>")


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
        path = url.path.lower()
        d, _, name = path.rpartition("/")
        if ("/" + name) not in PAGES or d not in DIRS:
            self._send(404, "Not found", "text/plain")
            return
        code = parse_qs(url.query, keep_blank_values=True).get("ProductCode", [""])[0]
        if VULN_MODE:
            status, body = run_query(code, url.path)
        else:
            # Patched: the value is escaped, the query always parses.
            status, body = 200, page("<p>No reviews yet for this product.</p>")
        self._send(status, body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
