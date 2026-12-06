#!/usr/bin/env python3
# Mock for CVE-2013-2498 — SimpleHRM index.php/user/setLogin "username" SQL injection.
#
# SimpleHRM 2.2 / 2.3 / 2.5 (flexycms/modules/user/user_manager.php, getUserDetail()):
#
#   getsingleindexrow('CALL get_search_sql("'.TABLE_PREFIX.'company",
#                      "email_id = \''.$name.'\' AND isactive = 1 LIMIT 1")');
#
# $_REQUEST is passed through mysql_escape_string() (or magic quotes), so a quote reaches
# the CALL as \' — which the double-quoted CALL argument turns back into a bare quote.
# The stored procedure then PREPAREs "SELECT * FROM hrm__company WHERE email_id = '<name>'
# AND isactive = 1 LIMIT 1", so the quote breaks out of the dynamic query. execute()
# prints "<br />Execute Error: <mysql error>" and getsingleindexrow() prints
# "<br />First Error: <mysql error>" then exits — the reply is only those two lines.
# A login that runs without error and does not match is redirected to the site root.
#
# SIMPLEHRM_MODE
#   vuln         : MySQL >= 5.1 — EXTRACTVALUE errors quote '~<sum>'.
#   vuln_noxpath : MySQL 5.0 — no EXTRACTVALUE (FUNCTION ... does not exist), only
#                  syntax errors quote the marker (response-analysis branch).
#   patched      : bound parameters — every login is a plain failed login (302).
#   noisy        : not SimpleHRM's bug — a page that prints a MySQL syntax error quoting the
#                  posted name for EVERY login, quote or not (and never runs EXTRACTVALUE);
#                  the no-quote control must keep it clean.
# SIMPLEHRM_DIR  : install base (default "/simplehrm", "" = web root).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SIMPLEHRM_MODE", "patched")
BASE = os.environ.get("SIMPLEHRM_DIR", "/simplehrm").rstrip("/")

LANDING = (
    "<html><head><title>SimpleHRM - Open Source Human Resource Mnagement .::</title></head>"
    "<body><form id=\"loginform\" name=\"loginform\" action=\"" + BASE
    + "/index.php/user/setLogin\" method=\"post\">"
    "<input name=\"username\"><input name=\"password\" type=\"password\"></form>"
    "<div class=\"ftr_txt\" align=\"center\">&copy; Copyright 2011 SimpleHRM</div>"
    "</body></html>"
)

XPATH = re.compile(
    r"^' or extractvalue\(1,concat\(0x7e,\(select (\d+)\+(\d+)\)\)\) or '$", re.I)


def sql_error(name):
    """MySQL's reply to the dynamic query, or None when it runs cleanly."""
    cond_tail = "' AND isactive = 1 LIMIT 1"
    if name.count("'") % 2 == 0:
        m = XPATH.match(name)
        if m:
            if MODE == "vuln_noxpath":
                return "FUNCTION hrm.extractvalue does not exist"
            return "XPATH syntax error: '~%d'" % (int(m.group(1)) + int(m.group(2)))
        if "'" not in name:
            return None
    # unbalanced quote: MySQL quotes the text after the break-out
    rest = name.split("'", 1)[1] if "'" in name else name
    return ("You have an error in your SQL syntax; check the manual that corresponds to your "
            "MySQL server version for the right syntax to use near '%s%s' at line 1"
            % (rest, cond_tail))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return self.path.split("?", 1)[0]

    def do_GET(self):
        p = self._path()
        if p in (BASE + "/", BASE + "/index.php") or (BASE and p == BASE):
            self._send(200, LANDING)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        p = self._path()
        if p != BASE + "/index.php/user/setLogin":
            return self.do_GET()
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        name = form.get("username", [""])[0]
        pw = form.get("password", [""])[0]
        if not name or not pw:
            return self._send(302, "", headers={"Location": BASE + "/"})
        if MODE == "noisy":
            return self._send(200, "<br />Execute Error: You have an error in your SQL syntax; "
                              "check the manual that corresponds to your MySQL server version "
                              "for the right syntax to use near '%s' at line 1\n" % name)
        if MODE in ("vuln", "vuln_noxpath"):
            err = sql_error(name)
            if err:
                return self._send(200, "<br />Execute Error: %s\n<br />First Error: %s\n"
                                  % (err, err))
        # no such account (patched: bound parameters, the name is just data)
        self._send(302, "", headers={"Location": BASE + "/"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
