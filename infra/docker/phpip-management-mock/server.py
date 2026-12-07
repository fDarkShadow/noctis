#!/usr/bin/env python3
"""phpIP Management mock — CVE-2008-0538 (login.php SQL injection).

Emulates POST login.php?req=validate (username / password / action=login).
The vulnerable application builds the lookup query with the unescaped
username inside quotes and passes the result straight to mysql_num_rows(),
so a failed query prints the PHP 5 warning "mysql_num_rows(): supplied
argument is not a valid MySQL result resource". Behaviour modelled on a
reconstructed sink on MariaDB (empty users table):
  - `X' and 1=IF(a+b=s,1,(SELECT 1 UNION SELECT 2)) and 'a'='a` fails
    ("Subquery returns more than 1 row") whenever a+b != s;
  - a stray quote is a syntax error; plain text is valid SQL.

PHPIP_MODE:
  vuln         errors displayed, quotes not escaped.
  vuln_noeval  errors displayed, a filter blanks requests containing IF( —
               the boolean proof cannot run, quote + control carries (QoD 75).
  alwayswarn   not vulnerable: prints the warning on every request — clean.
  patched      input escaped (magic_quotes / mysql_real_escape_string) — clean.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPIP_MODE", "patched")
PAGES = {"/login.php", "/phpip/login.php"}

BOOL_RE = re.compile(
    r"^[^']*' and 1=IF\((\d+)\+(\d+)=(\d+),1,\(SELECT 1 UNION SELECT 2\)\) and 'a'='a$", re.I)

HEAD = "<html><head><title>phpIP Management</title></head><body>\n"
FOOT = "</body></html>\n"
WARN = ("<br />\n<b>Warning</b>:  mysql_num_rows(): supplied argument is not a valid MySQL "
        "result resource in <b>/var/www/html/phpip/login.php</b> on line <b>42</b><br />\n")
FORM = ("<form method=post action='login.php?req=validate'>Username <input name=username> "
        "Password <input type=password name=password></form>\n")


def query_fails(username):
    """True when `... username='<username>' ...` is broken SQL on MariaDB."""
    if "'" not in username:
        return False
    m = BOOL_RE.match(username)
    if m:
        return int(m.group(1)) + int(m.group(2)) != int(m.group(3))
    return True  # lone quote: syntax error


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
        self._send(200, HEAD + FORM + FOOT)

    def do_POST(self):
        url = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if url.path not in PAGES:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        username = form.get("username", [""])[0]
        if MODE == "vuln_noeval" and "if(" in username.lower():
            self._send(200, HEAD + FOOT)
            return
        fails = MODE == "alwayswarn" or (MODE != "patched" and query_fails(username))
        body = HEAD + (WARN if fails else "") + "<p>Invalid username or password</p>\n" + FOOT
        self._send(200, body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
