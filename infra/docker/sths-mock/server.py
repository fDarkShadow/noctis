#!/usr/bin/env python3
"""STHS v2 Web Portal 2.2 mock — prospects.php 'team' SQL injection (CVE-2012-1217).

prospects.php pastes ?team=<x> unquoted into a 12-column SELECT and prints
mysql_error(). The shapes the feed sends are emulated:
  * -1 union select extractvalue(1,concat(0x7e,<a>*<b>)),2,...,12
        → "XPATH syntax error: '~<a×b>'"
  * -1 union select <identifier>,2,...,12 → "Unknown column '<x>' in 'field list'"
  * a number → the prospects page

Modes (STHS_MODE): vuln, mysql50 (no EXTRACTVALUE), patched (team cast to int),
reflect (honeypot echoing the query string).  STHS_DIR: install directory.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("STHS_MODE", "patched")
BASE = os.environ.get("STHS_DIR", "").rstrip("/")

HOME = ('<html><head><title>STHS Web Portal</title></head><body><h1>Home</h1>'
        '<div id="footer">Site powered by <a href="http://simhl.net">SIMHL.net</a></div></body></html>')
PAGE = ('<html><head><title>STHS Prospects</title></head><body><h1>Prospects</h1>'
        '{extra}<table><tr><td>No prospects found.</td></tr></table></body></html>')

TAIL = r",2,3,4,5,6,7,8,9,10,11,12$"
XPATH = re.compile(r"^-1 union select extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)" + TAIL, re.I)
IDENT = re.compile(r"^-1 union select ([A-Za-z_][A-Za-z0-9_]*)" + TAIL, re.I)


def team_error(team):
    m = XPATH.match(team)
    if m:
        if MODE == "mysql50":
            return "FUNCTION sths.extractvalue does not exist"
        return "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))
    m = IDENT.match(team)
    if m:
        return "Unknown column '%s' in 'field list'" % m.group(1)
    if re.match(r"^\d+$", team):
        return None
    return ("You have an error in your SQL syntax; check the manual that corresponds to your "
            "MySQL server version for the right syntax to use near '%s' at line 1" % team[:60])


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
        if url.path == BASE + "/home.php":
            self._send(200, HOME)
            return
        if url.path != BASE + "/prospects.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        raw = unquote(url.query)
        team = raw[5:] if raw.startswith("team=") else ""
        if MODE in ("vuln", "mysql50") and team:
            err = team_error(team)
            if err is not None:
                self._send(200, err)
                return
        extra = ""
        if MODE == "reflect" and raw:
            extra = "<p>XPATH syntax error: '~' for filter: %s</p>" % raw
        self._send(200, PAGE.format(extra=extra))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
