#!/usr/bin/env python3
"""AlienVault OSSIM mock — CVE-2013-5967 (RadarReport/*.php date_from SQL injection).

The report scripts build
    SELECT ... FROM datawarehouse.ssi_user WHERE date >= '<date_from>'
and, on a SQL error, print MySQL's message with the statement.

OSSIM_MODE:
  vuln     date_from unescaped: a stray quote prints the MySQL syntax error
           quoting the text after it and the datawarehouse.ssi_user table.
  patched  date_from escaped/validated: the report page is printed, no error.
  static   not vulnerable: every request prints a fixed SQL error page that
           names the table but never quotes the request — must stay clean.
  echo     not vulnerable: echoes the query string and the words "error in
           your SQL syntax" never appear next to it with the table — must
           stay clean.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("OSSIM_MODE", "patched")
DIRS = ("", "/ossim")
SCRIPTS = (
    "radar-iso27001-potential.php",
    "radar-iso27001-A12IS_acquisition-pot.php",
    "radar-iso27001-A11AccessControl-pot.php",
    "radar-iso27001-A10Com_OP_Mgnt-pot.php",
    "radar-pci-potential.php",
)
PATHS = {d + "/RadarReport/" + s for d in DIRS for s in SCRIPTS}


def page(inner):
    return ("<html><body><h1>OSSIM Radar Report</h1>%s</body></html>" % inner).encode()


def sql_error(frag):
    return ("You have an error in your SQL syntax; check the manual that corresponds to your "
            "MySQL server version for the right syntax to use near '%s' at line 1 "
            "SELECT * FROM datawarehouse.ssi_user WHERE date >= '%s'" % (frag, frag))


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
        u = urlsplit(self.path)
        if u.path not in PATHS:
            return self._send(404, "Not found")
        q = parse_qs(u.query, keep_blank_values=True)
        date = q.get("date_from", [""])[0]
        if MODE == "static":
            return self._send(200, page("<p>You have an error in your SQL syntax</p><p>datawarehouse.ssi_user</p>"))
        if MODE == "echo":
            return self._send(200, page("<p>%s</p>" % u.query))
        if MODE == "vuln" and "'" in date:
            return self._send(200, page("<p>%s</p>" % sql_error(date.split("'", 1)[1])))
        self._send(200, page("<p>Report for %s</p>" % "".join(c for c in date if c.isdigit() or c == "-")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
