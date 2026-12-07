#!/usr/bin/env python3
"""Etomite CMS 0.6.1 (PHP + MySQL) mock — CVE-2006-6048.

index.php splices id into
    SELECT * FROM etomite_site_content WHERE etomite_site_content.id = '<id>'
and, when the query fails, prints Etomite's error page with the MySQL error and
the executed SQL (<span id='sqlHolder'>…</span>).

ETOMITE_MODE:
  vuln      id raw, MySQL >= 5.1: constant EXTRACTVALUE fails with
            "XPATH syntax error: '~<n>'", a stray quote gives a syntax error.
  vuln_old  same, MySQL 5.0: no EXTRACTVALUE ("FUNCTION ... does not exist").
  patched   magic_quotes style: quotes escaped (\\'), never an SQL error, but a
            failed lookup is silent (no SQL printed).
  echo      not Etomite: catch-all 200 page echoing the decoded URL.
  generic   other PHP app with the same index.php?id= SQLi, plain error page,
            no Etomite markers — must not be reported.
ETOMITE_DIR: install dir (default "" = web root; e.g. /etomite).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("ETOMITE_MODE", "patched")
BASE = os.environ.get("ETOMITE_DIR", "")

HOME = ("<html><head><title>Etomite</title>"
        '<meta name="generator" content="Etomite 0.6.1" /></head>'
        "<body><h1>Welcome</h1><p>Powered by Etomite</p></body></html>")
NOTFOUND = ("<html><head><title>Etomite</title></head><body>"
            "<h1>Page not found</h1><p>Powered by Etomite</p></body></html>")

XV = re.compile(r"^[^']*' AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\) AND '1'='1$", re.I)


def run_query(value):
    """Emulate MySQL on  WHERE ... id = '<value>'. Returns None or an error."""
    if "'" not in value:
        return None
    m = XV.match(value)
    if m:
        if MODE == "vuln_old":
            return "FUNCTION etomite.extractvalue does not exist"
        return "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))
    rest = value[value.index("'"):] + "'"
    return ("You have an error in your SQL syntax; check the manual that "
            "corresponds to your MySQL server version for the right syntax to "
            "use near '%s' at line 1" % rest[:60])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=iso-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Server", "Apache/2.0.59 (Unix) PHP/5.2.0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        if MODE == "echo":
            self._send(200, "<html><body><p>Requested: %s</p></body></html>" % unquote(self.path))
            return
        if u.path not in (BASE + "/index.php", BASE + "/") and not (BASE == "" and u.path == "/"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if "id" not in q:
            self._send(200, HOME)
            return
        val = q["id"]
        if MODE in ("vuln", "vuln_old", "generic"):
            err = run_query(val)
            if err:
                if MODE == "generic":
                    self._send(200, "<html><body><b>Database error:</b> %s</body></html>" % err)
                    return
                sql = "SELECT * FROM etomite_site_content WHERE etomite_site_content.id = '%s'" % val
                self._send(200, (
                    "<html><head><title>Etomite</title></head><body>"
                    "<b>Etomite Parse Error</b><br>Execution of a query to the database failed - %s<br>"
                    "<b>SQL: <span id='sqlHolder'>%s</span></b></body></html>" % (err, sql)))
                return
        elif MODE == "patched":
            # quotes escaped: lookup just finds nothing
            pass
        self._send(200, NOTFOUND)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
