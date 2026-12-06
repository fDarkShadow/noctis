#!/usr/bin/env python3
"""phpMyDirectory mock — CVE-2012-5288 (page.php id SQL injection).

page.php runs `SELECT ... FROM pages WHERE id=<id>` and prints the MySQL error
when the query breaks (behaviour of MariaDB for these shapes):
  - `1'` is a syntax error; `1''` and plain numbers are valid;
  - `1 and 1=IF(a+b=s,1,(SELECT 1 UNION SELECT 2))` fails ("Subquery returns
    more than 1 row") whenever a+b != s.

PMD_MODE:
  vuln         phpMyDirectory 1.3.3, errors displayed.
  vuln_nounion a filter blanks any request holding UNION — only the quote +
               control branch (QoD 75) can fire.
  alwayserror  not vulnerable: prints the syntax error on every request.
  patched      phpMyDirectory 1.4.1: id cast to int.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("PMD_MODE", "patched")
PREFIXES = ("", "/phpMyDirectory")
BOOL_RE = re.compile(r"^(\d+) and 1=IF\((\d+)\+(\d+)=(\d+),1,\(SELECT 1 UNION SELECT 2\)\)$", re.I)
SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to your "
          "MariaDB server version for the right syntax to use near '{near}' at line 1")
SUBQ = "Subquery returns more than 1 row"


def sql_error(idv):
    if re.fullmatch(r"\d+(''|)", idv):
        return None
    m = BOOL_RE.match(idv)
    if m:
        return None if int(m.group(2)) + int(m.group(3)) == int(m.group(4)) else SUBQ
    return SYNTAX.format(near=idv[-10:])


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
        path = url.path
        for p in PREFIXES:
            if p and path.startswith(p + "/"):
                path = path[len(p):]
        if path == "/index.php":
            self._send(200, "<html><body><h1>Directory</h1><a href='http://www.phpmydirectory.com'>phpMyDirectory.com</a></body></html>")
            return
        if path != "/page.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        idv = parse_qs(url.query, keep_blank_values=True).get("id", [""])[0]
        if MODE == "patched":
            idv = str(int(re.match(r"\d*", idv).group() or 0))
        if MODE == "vuln_nounion" and "union" in idv.lower():
            self._send(200, "<html><body></body></html>")
            return
        err = SYNTAX.format(near=idv[-10:]) if MODE == "alwayserror" else sql_error(idv)
        body = "<html><body><h1>Page</h1>"
        body += f"<p>{err}</p>" if err else "<p>Page content</p>"
        self._send(200, body + "</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
