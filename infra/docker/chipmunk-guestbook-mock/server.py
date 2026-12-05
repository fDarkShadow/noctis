#!/usr/bin/env python3
"""Mock for CVE-2008-6368 — Chipmunk Guestbook 1.4 index.php start SQL injection.

index.php (under CHIPMUNK_DIR, default /guestbook) builds
    Select * FROM gb_entries order by ID DESC LIMIT <start>, 20
with start unquoted and runs it with `or die(mysql_error())`, so a failing
query prints the raw MySQL error instead of the page. A normal page ends with
the "Powered by (c) Chipmunk Guestbook" footer.

Modes (CHIPMUNK_MODE):
  vuln         MySQL 5.x / MariaDB: "0,1 PROCEDURE ANALYSE(EXTRACTVALUE(1,
               CONCAT(0x7e,a*b)),1)" fails with "XPATH syntax error: '~<a*b>'"
               (as MariaDB 10.11 does through PHP mysqli); any other non-numeric
               start gives the MySQL syntax error quoting the rest of the query.
  vuln_mysql8  MySQL 8 (no PROCEDURE ANALYSE): every non-numeric start gives the
               syntax error only.
  patched      start goes through intval(): never an SQL error.
  reflect      (TN) start echoed raw in the page, no SQL error at all.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CHIPMUNK_MODE", "patched")
BASE = os.environ.get("CHIPMUNK_DIR", "/guestbook").rstrip("/")
NUM = 20

FOOTER = ("<br><center><font size='2'>Powered by &copy; "
          "<A href='http://www.chipmunk-scripts.com'>Chipmunk Guestbook</a></font></center>")
HEAD = ("<html><head><title>Guestbook</title></head><body><center>"
        "<table width=95% border='0'><tr class='headline'><td><b>Guestbook</b></td></tr>")
ENTRIES = ("<tr class='mainrow'><td>Sat Nov 1 2008<br>Alice<br>France</td>"
           "<td>Nice site!</td></tr>")

ANALYSE = re.compile(
    r"\s*\d+\s*,\s*\d+\s+procedure\s+analyse\s*\(\s*extractvalue\s*\(\s*1\s*,\s*"
    r"concat\s*\(\s*0x7e\s*,\s*(\d+)\s*\*\s*(\d+)\s*\)\s*\)\s*,\s*\d+\s*\)\s*(?:--\s.*|#.*)?",
    re.I | re.S)


def syntax_error(start):
    query_tail = f"{start}, {NUM}"
    m = re.match(r"\s*\d+", query_tail)
    near = query_tail[m.end():] if m else query_tail
    return ("You have an error in your SQL syntax; check the manual that corresponds "
            "to your MySQL server version for the right syntax to use near "
            f"'{near[:80]}' at line 1")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def page(self, extra=""):
        return HEAD + extra + ENTRIES + "</table></center>" + FOOTER + "</body></html>"

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path != BASE + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        qs = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        start = qs.get("start", ["0"])[0]

        if MODE == "reflect":
            self._send(200, self.page(f"<tr><td>Page start: {start}</td></tr>"))
            return
        if MODE not in ("vuln", "vuln_mysql8") or re.fullmatch(r"\s*\d+\s*", start):
            # patched: intval($start); numeric start: normal page
            self._send(200, self.page())
            return
        m = ANALYSE.fullmatch(start)
        if MODE == "vuln" and m:
            err = "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))
        else:
            err = syntax_error(start)
        # die(mysql_error()) after the page header has been printed
        self._send(200, HEAD + err)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
