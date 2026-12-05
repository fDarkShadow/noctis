#!/usr/bin/env python3
"""VTLS Virtua InfoStation.cgi mock (CVE-2014-2081).

VIRTUA_MODE:
  vuln      — login fields concatenated into the SQL statement (POST and GET)
  vuln_get  — same, but the POST form is ignored (only the GET form of the advisory)
  patched   — quotes doubled before building the statement (2013.2.4 / 2014.1.1)
VIRTUA_DIR: directory the product is installed under (default: web root).

The SQL "parser" follows Oracle quoting rules: a literal ends at a quote not followed by
another quote. Anything left between the literals that is not the expected statement
skeleton raises ORA-00933, an unterminated literal ORA-01756. The error page prints the
failing statement after the error, as the real CGI does.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VIRTUA_MODE", "patched")
BASE = os.environ.get("VIRTUA_DIR", "").rstrip("/")
CGI = BASE + "/web_reports/cgi-bin/InfoStation.cgi"

SKELETON = "SELECT staff_id FROM ws_staff WHERE username=? AND password=?"

LOGIN_PAGE = """<html><head><title>InfoStation - Log In</title></head>
<body><div class="banner"><span class="vendor">vtls</span> <span class="product">Virtua</span></div>
<h2>InfoStation - Log In</h2>
<form method="post" action="InfoStation.cgi">
<input type="hidden" name="mod" value="login"><input type="hidden" name="func" value="process">
<select name="database"><option value="1">Virtua</option></select>
<input name="username"> <input type="password" name="password">
<input type="submit" value="Log In"></form></body></html>"""


def parse(stmt):
    """Return None when the statement is valid, else the Oracle error text."""
    out, i, n = [], 0, len(stmt)
    while i < n:
        if stmt[i] != "'":
            out.append(stmt[i])
            i += 1
            continue
        i += 1
        while True:
            if i >= n:
                return "ORA-01756: quoted string not properly terminated"
            if stmt[i] == "'":
                if i + 1 < n and stmt[i + 1] == "'":
                    i += 2
                    continue
                i += 1
                break
            i += 1
        out.append("?")
    if "".join(out) != SKELETON:
        return "ORA-00933: SQL command not properly ended"
    return None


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

    def _handle(self, params):
        p = {k: v[0] for k, v in params.items()}
        if p.get("mod") != "login" or p.get("func") != "process":
            return self._send(200, LOGIN_PAGE)
        user, pw = p.get("username", ""), p.get("password", "")
        if MODE == "patched":
            user, pw = user.replace("'", "''"), pw.replace("'", "''")
        stmt = SKELETON.replace("?", "'%s'" % user, 1).replace("?", "'%s'" % pw, 1)
        err = parse(stmt)
        if err:
            return self._send(200, "<html><body><h3>SQL error</h3><p>%s</p><p>SQL command: %s</p></body></html>"
                              % (err, html.escape(stmt, quote=False)))
        return self._send(200, "<html><body><p class=\"error\">Invalid username or password.</p></body></html>")

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != CGI:
            return self._send(404, "Not found", "text/plain")
        self._handle(parse_qs(u.query, keep_blank_values=True))

    def do_POST(self):
        u = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("latin-1")
        if u.path != CGI:
            return self._send(404, "Not found", "text/plain")
        if MODE == "vuln_get":
            return self._send(200, LOGIN_PAGE)
        self._handle(parse_qs(body, keep_blank_values=True))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
