#!/usr/bin/env python3
"""Netsweeper WebAdmin mock — remotereporter/load_logfiles.php `server` SQL injection (CVE-2014-9612).

NETSWEEPER_MODE:
  vuln          the `server` value is concatenated into a double-quoted MySQL
                (>= 5.1) query: a stray quote yields the MySQL syntax error, and an
                EXTRACTVALUE(1, CONCAT(0x7e, (SELECT a+b))) payload yields the
                "XPATH syntax error: '~<a+b>'" message with the computed sum.
  vuln_mysql50  same injection on MySQL 5.0 (no EXTRACTVALUE): only the syntax error.
  vuln_escaped  same as vuln, but the page HTML-escapes the error text (quotes → &#x27;).
  patched       the value is escaped / bound: never a SQL error.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NETSWEEPER_MODE", "patched")

XPATH = re.compile(
    r'^"\s+OR\s+extractvalue\(1,concat\(0x7e,\(SELECT\s+(\d+)\+(\d+)\)\)\)\s+OR\s+"$', re.I
)


def query_error(server):
    """MySQL error text the vulnerable page prints for this `server` value, or None."""
    if MODE == "patched" or '"' not in server:
        return None
    m = XPATH.match(server)
    if m:
        if MODE in ("vuln", "vuln_escaped"):
            total = int(m.group(1)) + int(m.group(2))
            return "XPATH syntax error: '~%d'" % total
        return "FUNCTION netsweeper.extractvalue does not exist"
    # SELECT ... WHERE server="<value>" — the value's first quote closes the literal.
    rest = server.split('"', 1)[1]
    near = (rest + '" ORDER BY logfile')[:80]
    return (
        "You have an error in your SQL syntax; check the manual that corresponds to "
        "your MySQL server version for the right syntax to use near '%s' at line 1" % near
    )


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
        if url.path == "/remotereporter/load_logfiles.php":
            qs = parse_qs(url.query, keep_blank_values=True)
            server = qs.get("server", [""])[0]
            err = query_error(server)
            if err:
                if MODE == "vuln_escaped":
                    err = html.escape(err, quote=True)
                self._send(200, "<html><body>Error: %s</body></html>" % err)
            else:
                self._send(
                    200,
                    "<html><body><select name=\"logfile\"></select>"
                    "<!-- server: %s --></body></html>" % html.escape(server),
                )
        elif url.path == "/webadmin/":
            self._send(200, "<html><title>Netsweeper WebAdmin</title></html>")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
