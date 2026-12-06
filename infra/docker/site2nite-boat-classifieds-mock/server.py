#!/usr/bin/env python3
"""Mock for Site2Nite Boat Classifieds — CVE-2010-2687 / CVE-2010-2688.

Classic ASP + Access boat listing site. The listing pages splice the numeric
id parameter unquoted into a JET query:
    detail.asp?ID=<id>        -> SELECT * FROM tblboats WHERE ID=<id>   (CVE-2010-2688)
    printdetail.asp?Id=<id>   -> same lookup, printable page             (CVE-2010-2687)
A matching row renders the boat page ("BOAT DETAILS - Site Id N" and the
"Seller Information:" block); no row makes ADO raise "Either BOF or EOF is
True"; a broken query prints the JET error block.

The query really runs on an in-memory SQLite database.

BOAT_MODE:
  vuln     — id spliced raw
  patched  — id passed through CLng(): a non-numeric id gives the VBScript
             "Type mismatch" error, a numeric one the normal lookup
  always   — TN: every request renders the first boat, whatever the id
             (the page ignores the id / falls back to a default listing)
  waf      — TN: like vuln, but a WAF answers 403 to an "or a=b" id whose two
             numbers differ, so only the always-false control is blocked
BOAT_DIR   — install directory (default /boat-webdesign; "" = web root)
"""
import os
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BOAT_MODE", "patched")
BASE = os.environ.get("BOAT_DIR", "/boat-webdesign").rstrip("/")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE tblboats (ID INTEGER, title TEXT, price TEXT, seller TEXT)")
DB.executemany(
    "INSERT INTO tblboats VALUES (?,?,?,?)",
    [(661, "1998 Bayliner 2655 Ciera", "$18,500", "John Smith"),
     (662, "2004 Sea Ray 240 Sundeck", "$29,900", "Mary Jones")],
)


def jet_error(where, page):
    return (
        '<font face="Arial" size=2>\n<p>Microsoft JET Database Engine</font> '
        "<font face=\"Arial\" size=2>error '80040e14'</font>\n<p>\n"
        '<font face="Arial" size=2>Syntax error (missing operator) in query expression '
        "'ID=" + where + "'.</font>\n<p>\n"
        '<font face="Arial" size=2>' + page + '</font><font face="Arial" size=2>, line 31</font>\n'
    )


def eof_error(page):
    return (
        '<font face="Arial" size=2>\n<p>ADODB.Field</font> '
        "<font face=\"Arial\" size=2>error '800a0bcd'</font>\n<p>\n"
        '<font face="Arial" size=2>Either BOF or EOF is True, or the current record has been '
        "deleted. Requested operation requires a current record.</font>\n<p>\n"
        '<font face="Arial" size=2>' + page + '</font><font face="Arial" size=2>, line 40</font>\n'
    )


def boat_page(row, printable):
    title = "Print" if printable else "Details"
    return (
        "<html><head><title>Boat Classifieds - " + title + "</title></head><body>\n"
        '<table><tr><td class="hdr">BOAT DETAILS - Site Id ' + str(row[0]) + "</td></tr>\n"
        "<tr><td>" + row[1] + "</td><td>" + row[2] + "</td></tr>\n"
        "<tr><td><b>Seller Information:</b></td><td>" + row[3] + "</td></tr></table>\n"
        '<a href="/boat-webdesign/default.asp">Back</a></body></html>\n'
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "Microsoft-IIS/6.0")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        page = path[len(BASE):] if path.startswith(BASE + "/") else None
        if page is None or page.lower() not in ("/detail.asp", "/printdetail.asp"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        printable = page.lower() == "/printdetail.asp"
        params = {k.lower(): v for k, v in urllib.parse.parse_qsl(query, keep_blank_values=True)}
        raw = params.get("id", "")
        asp = BASE + page

        if MODE == "always":
            row = DB.execute("SELECT * FROM tblboats ORDER BY ID LIMIT 1").fetchone()
            self._send(200, boat_page(row, printable))
            return
        m = re.search(r"(?i)\bor\s+(\d+)\s*=\s*(\d+)", raw)
        if MODE == "waf" and m and m.group(1) != m.group(2):
            self._send(403, "<html><body><h1>403 Forbidden</h1>Request blocked.</body></html>")
            return
        if MODE == "patched":
            if not re.fullmatch(r"\s*-?\d+\s*", raw):
                self._send(500, "<font face=\"Arial\" size=2>Microsoft VBScript runtime </font> "
                                "<font face=\"Arial\" size=2>error '800a000d'</font>\n<p>\n"
                                "<font face=\"Arial\" size=2>Type mismatch: 'CLng'</font>\n")
                return
            raw = str(int(raw))
        try:
            row = DB.execute("SELECT * FROM tblboats WHERE ID=" + raw).fetchone()
        except sqlite3.Error:
            self._send(500, jet_error(raw, asp))
            return
        if row is None:
            self._send(500, eof_error(asp))
            return
        self._send(200, boat_page(row, printable))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
