#!/usr/bin/env python3
"""MailGust 1.9 mock — password reminder email SQL injection (CVE-2005-3063).

The reminder (POST index.php method=remind_password&list=maillistuser) runs
  SELECT * FROM maillist_maillistuser WHERE email='<email>'
A failed query prints gorum's database error page: the MySQL error message and
the query text.

MAILGUST_MODE:
  vuln          email pasted raw (magic_quotes_gpc off), MySQL 5.1+ errors
  vuln_mysql50  same, but MySQL 5.0 (no extractvalue: "FUNCTION ... does not exist")
  patched       email escaped (magic_quotes_gpc on): no SQL error, unknown address
MAILGUST_DIR: install directory (default /mailgust; "" = web root).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MAILGUST_MODE", "patched")
DIR = os.environ.get("MAILGUST_DIR", "/mailgust").rstrip("/")

FOOTER = ('<p align="center" class="footer">Powered by <a href="http://www.mailgust.org" '
          'target="_blank">Mailgust</a> 1.9</p>')


def page(title, inner):
    return ("<html><head><title>%s</title></head><body>\n"
            '<table width="100%%"><tr><td>%s</td></tr></table>\n%s\n</body></html>\n'
            % (title, inner, FOOTER))


XPATH = re.compile(r"and\(extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)\)and'", re.I)


def run_query(email):
    """Return (error message or None) for the reminder lookup."""
    if MODE == "patched":
        email = email.replace("\\", "\\\\").replace("'", "\\'")
    query = "SELECT * FROM maillist_maillistuser WHERE email='%s'" % email
    if "'" not in email or MODE == "patched":
        return None, query
    m = XPATH.search(email)
    head = email.split("'", 1)
    # balanced: <x>'and(extractvalue(...))and'<y>  -> valid SQL
    if m and email.count("'") == 2 and head[1].lower().startswith("and(extractvalue("):
        if MODE == "vuln_mysql50":
            return "FUNCTION mailgust.extractvalue does not exist", query
        prod = int(m.group(1)) * int(m.group(2))
        return "XPATH syntax error: '~%d'" % prod, query
    near = head[1] + "'"
    return ("You have an error in your SQL syntax; check the manual that corresponds to "
            "your MySQL server version for the right syntax to use near '%s' at line 1" % near[:80]), query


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

    def _params(self):
        q = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        if self.command == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n).decode("latin-1") if n else ""
            q.update(parse_qs(raw, keep_blank_values=True))
        return {k: v[0] for k, v in q.items()}

    def do_GET(self):
        path = urlsplit(self.path).path
        if path not in (DIR + "/index.php", DIR + "/"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        p = self._params()
        if p.get("method") == "remind_password":
            err, query = run_query(p.get("email", ""))
            if err:
                self._send(200, page("MailGust", "<b>Mysql error:</b> %s<br>\n<b>Query:</b> %s" % (err, query)))
            else:
                self._send(200, page("MailGust", "There is no user registered with this email address."))
            return
        self._send(200, page("MailGust", '<a href="index.php?method=remind_password_form&list=maillistuser">'
                                         "Forgot your password?</a>"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
