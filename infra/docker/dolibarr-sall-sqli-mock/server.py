#!/usr/bin/env python3
"""Dolibarr 3.1.0 RC and earlier — authenticated SQL injection in user/index.php `sall` (CVE-2011-4802).

DOLIBARR_MODE
  vuln     the `sall` value is concatenated into the user-list query; a quote that breaks the query makes
           Dolibarr print the database error ("XPATH syntax error: ':<value>'") for EXTRACTVALUE
  patched  `sall` is escaped, the list page is served
DOLIBARR_DIR  install folder, default "" (web root)
The page needs a login: the POSTed username/password (admin / noctis-pw) are checked, otherwise the login form is shown.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DOLIBARR_MODE", "patched")
DIR = os.environ.get("DOLIBARR_DIR", "").rstrip("/")
XP = re.compile(r"EXTRACTVALUE\(0,CONCAT\(0x3a,\(SELECT (\d+)\*(\d+)\)\)\)", re.I)

LOGIN = '<html><body><form method="post"><input type="hidden" name="loginfunction" value="loginfunction"><input name="username"><input type="password" name="password"></form></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _users(self, form):
        u = urlsplit(self.path)
        if u.path != DIR + "/user/index.php":
            return self._send(404, "Not found")
        if form.get("loginfunction") != ["loginfunction"] or form.get("username") != ["admin"] or form.get("password") != ["noctis-pw"]:
            return self._send(200, LOGIN)
        sall = parse_qs(u.query, keep_blank_values=True).get("sall", [""])[0]
        if MODE == "vuln" and "'" in sall:
            m = XP.search(sall)
            if m:
                val = int(m.group(1)) * int(m.group(2))
                err = "XPATH syntax error: ':%d'" % val
            else:
                err = "You have an error in your SQL syntax"
            return self._send(200, "<html><body><div class=\"error\"><b>Dolibarr has detected a technical error.</b><br>"
                              "<b>Latest database access request error:</b> SELECT u.rowid FROM llx_user as u WHERE 1=1 "
                              "<br><b>Information for latest database access request error:</b> %s<br></div></body></html>" % err)
        return self._send(200, "<html><body><div class=\"titre\">Users list</div><a href=\"%s/user/logout.php\">Logout</a></body></html>" % DIR)

    def do_GET(self):
        self._send(200, LOGIN) if urlsplit(self.path).path == DIR + "/user/index.php" else self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        self._users(parse_qs(self.rfile.read(n).decode(), keep_blank_values=True))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
